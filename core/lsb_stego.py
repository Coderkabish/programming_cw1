"""Least Significant Bit image steganography implementation."""

from __future__ import annotations

import os
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Iterator

from PIL import Image, UnidentifiedImageError

from core.bit_manipulation import BitBuffer
from core.content import PayloadContent, PayloadKind
from core.errors import (
    CorruptPayloadError,
    NoHiddenMessageError,
    UnsupportedImageError,
)
from core.payload import (
    AUTH_TAG_SIZE,
    CHECKSUM_SIZE,
    ENVELOPE_SIZE,
    HEADER_SIZE,
    LEGACY_VERSION,
    PayloadCodec,
    PayloadHeader,
)

LOSSLESS_OUTPUT_FORMATS = {".png": "PNG", ".bmp": "BMP"}


@dataclass(frozen=True, slots=True)
class ImageInfo:
    """Capacity information shown by the user interface."""

    width: int
    height: int
    mode: str
    image_format: str
    capacity_bytes: int

    def content_capacity(self, encrypted: bool = False, name: str = "") -> int:
        """Return usable content bytes after packet and name overhead."""
        return max(0, self.capacity_bytes - PayloadCodec.overhead(encrypted, name))

    def message_capacity(self, encrypted: bool = False) -> int:
        """Compatibility wrapper for text capacity."""
        return self.content_capacity(encrypted)


@dataclass(frozen=True, slots=True)
class PayloadInfo:
    """Safe metadata that can be inspected without decoding secret content."""

    kind: PayloadKind
    encrypted: bool
    version: int
    stored_bytes: int
    packet_bytes: int

    @property
    def message_bytes(self) -> int:
        """Compatibility alias for the former text-only metadata field."""
        return self.stored_bytes


class LSBSteganography:
    """Encode and decode typed binary payloads in image RGB channels.

    For a packet containing ``b`` bits, encoding and decoding both run in O(b)
    time. Only one bit in each colour channel is changed, so a channel value
    differs from the carrier by at most one.
    """

    @classmethod
    def inspect_image(cls, image_path: str | os.PathLike[str]) -> ImageInfo:
        """Read image metadata and calculate its three-channel capacity."""
        path = cls._existing_path(image_path, "Image")
        try:
            with Image.open(path) as image:
                width, height = image.size
                if width <= 0 or height <= 0:
                    raise UnsupportedImageError("The selected image has no pixels.")
                return ImageInfo(
                    width=width,
                    height=height,
                    mode=image.mode,
                    image_format=image.format or path.suffix.lstrip(".").upper(),
                    capacity_bytes=(width * height * 3) // 8,
                )
        except UnidentifiedImageError as exc:
            raise UnsupportedImageError(
                "The selected file is not a readable image."
            ) from exc
        except OSError as exc:
            raise UnsupportedImageError(
                f"The image could not be opened: {exc}"
            ) from exc

    @classmethod
    def max_content_bytes(
        cls,
        image_path: str | os.PathLike[str],
        encrypted: bool = False,
        name: str = "",
    ) -> int:
        """Return exact available bytes for a named current-format payload."""
        return cls.inspect_image(image_path).content_capacity(encrypted, name)

    @classmethod
    def max_message_bytes(
        cls,
        image_path: str | os.PathLike[str],
        encrypted: bool = False,
    ) -> int:
        """Return exact available UTF-8 text bytes."""
        return cls.max_content_bytes(image_path, encrypted)

    @classmethod
    def encode(
        cls,
        image_path: str | os.PathLike[str],
        secret_message: str,
        output_path: str | os.PathLike[str],
        password: str | None = None,
    ) -> bool:
        """Embed UTF-8 text and atomically save a PNG or BMP image."""
        return cls.encode_content(
            image_path,
            PayloadContent.from_text(secret_message),
            output_path,
            password=password,
        )

    @classmethod
    def encode_file(
        cls,
        image_path: str | os.PathLike[str],
        file_path: str | os.PathLike[str],
        output_path: str | os.PathLike[str],
        password: str | None = None,
    ) -> bool:
        """Embed one file, including its safe base name."""
        return cls.encode_content(
            image_path,
            PayloadContent.from_file(file_path),
            output_path,
            password=password,
        )

    @classmethod
    def encode_folder(
        cls,
        image_path: str | os.PathLike[str],
        folder_path: str | os.PathLike[str],
        output_path: str | os.PathLike[str],
        password: str | None = None,
    ) -> bool:
        """Compress and embed an entire folder tree."""
        return cls.encode_content(
            image_path,
            PayloadContent.from_folder(folder_path),
            output_path,
            password=password,
        )

    @classmethod
    def encode_content(
        cls,
        image_path: str | os.PathLike[str],
        content: PayloadContent,
        output_path: str | os.PathLike[str],
        password: str | None = None,
    ) -> bool:
        """Embed typed binary content and atomically save a lossless image."""
        input_path = cls._existing_path(image_path, "Carrier image")
        destination = Path(output_path).expanduser()
        output_format = LOSSLESS_OUTPUT_FORMATS.get(destination.suffix.lower())
        if output_format is None:
            raise UnsupportedImageError(
                "Save the encoded image as PNG or BMP so the hidden bits remain intact."
            )

        packet = PayloadCodec.pack_content(content, password)
        try:
            with Image.open(input_path) as source:
                encoded = cls._normalise_image(source)
        except UnidentifiedImageError as exc:
            raise UnsupportedImageError(
                "The carrier file is not a readable image."
            ) from exc
        except OSError as exc:
            raise UnsupportedImageError(
                f"The carrier image could not be processed: {exc}"
            ) from exc

        capacity_bits = encoded.width * encoded.height * 3
        required_bits = len(packet) * 8
        if required_bits > capacity_bits:
            available = max(
                0,
                capacity_bits // 8
                - PayloadCodec.overhead(password is not None, content.name),
            )
            encoded.close()
            label = "Message" if content.kind is PayloadKind.TEXT else "Payload"
            raise ValueError(
                f"{label} is too large for this image. "
                f"Maximum content: {available:,} bytes; required: "
                f"{len(content.data):,} bytes."
            )

        cls._embed_packet(encoded, packet)
        if output_format == "BMP" and encoded.mode != "RGB":
            rgb_image = encoded.convert("RGB")
            encoded.close()
            encoded = rgb_image

        destination.parent.mkdir(parents=True, exist_ok=True)
        temporary_path: Path | None = None
        try:
            with tempfile.NamedTemporaryFile(
                prefix=f".{destination.stem}-",
                suffix=destination.suffix,
                dir=destination.parent,
                delete=False,
            ) as temporary:
                temporary_path = Path(temporary.name)
            encoded.save(temporary_path, format=output_format)
            os.replace(temporary_path, destination)
        finally:
            encoded.close()
            if temporary_path is not None and temporary_path.exists():
                temporary_path.unlink()

        return True

    @classmethod
    def decode(
        cls,
        image_path: str | os.PathLike[str],
        password: str | None = None,
        *,
        allow_legacy: bool = False,
    ) -> str:
        """Compatibility wrapper that decodes text payloads."""
        return cls.decode_payload(
            image_path, password=password, allow_legacy=allow_legacy
        ).to_text()

    @classmethod
    def decode_payload(
        cls,
        image_path: str | os.PathLike[str],
        password: str | None = None,
        *,
        allow_legacy: bool = False,
    ) -> PayloadContent:
        """Extract and authenticate hidden text, file, or folder content."""
        path = cls._existing_path(image_path, "Stego image")
        try:
            with Image.open(path) as source:
                image = cls._normalise_image(source)
        except UnidentifiedImageError as exc:
            raise UnsupportedImageError(
                "The selected file is not a readable image."
            ) from exc
        except OSError as exc:
            raise UnsupportedImageError(
                f"The image could not be processed: {exc}"
            ) from exc

        try:
            bits = cls._iter_lsb_bits(image)
            header_bytes = cls._read_bytes(bits, HEADER_SIZE)
            try:
                header = PayloadHeader.from_bytes(header_bytes)
            except NoHiddenMessageError:
                if allow_legacy:
                    return PayloadContent.from_text(cls._decode_legacy_image(image))
                raise

            capacity_bytes = (image.width * image.height * 3) // 8
            if header.packet_length > capacity_bytes:
                raise CorruptPayloadError(
                    "The embedded payload length exceeds the image capacity."
                )

            protected = cls._read_bytes(bits, header.payload_length)
            return PayloadCodec.unpack_content(header, protected, password)
        finally:
            image.close()

    @classmethod
    def inspect_payload(cls, image_path: str | os.PathLike[str]) -> PayloadInfo:
        """Inspect a payload header without reading secret content."""
        path = cls._existing_path(image_path, "Stego image")
        try:
            with Image.open(path) as source:
                image = cls._normalise_image(source)
        except (UnidentifiedImageError, OSError) as exc:
            raise UnsupportedImageError(
                "The selected file is not a readable image."
            ) from exc

        try:
            header = PayloadHeader.from_bytes(
                cls._read_bytes(cls._iter_lsb_bits(image), HEADER_SIZE)
            )
            capacity_bytes = (image.width * image.height * 3) // 8
            if header.packet_length > capacity_bytes:
                raise CorruptPayloadError(
                    "The embedded payload length exceeds the image capacity."
                )
            integrity_bytes = AUTH_TAG_SIZE if header.encrypted else CHECKSUM_SIZE
            envelope_bytes = 0 if header.version == LEGACY_VERSION else ENVELOPE_SIZE
            return PayloadInfo(
                kind=header.kind,
                encrypted=header.encrypted,
                version=header.version,
                stored_bytes=max(
                    0, header.payload_length - integrity_bytes - envelope_bytes
                ),
                packet_bytes=header.packet_length,
            )
        finally:
            image.close()

    @classmethod
    def decode_legacy(cls, image_path: str | os.PathLike[str]) -> str:
        """Decode an image created by the original null-terminated algorithm."""
        path = cls._existing_path(image_path, "Legacy stego image")
        try:
            with Image.open(path) as source:
                image = cls._normalise_image(source)
        except (UnidentifiedImageError, OSError) as exc:
            raise UnsupportedImageError(
                "The selected file is not a readable image."
            ) from exc

        try:
            return cls._decode_legacy_image(image)
        finally:
            image.close()

    @staticmethod
    def _normalise_image(source: Image.Image) -> Image.Image:
        """Create an editable image while preserving a PNG alpha channel."""
        mode = "RGBA" if "A" in source.getbands() else "RGB"
        return source.convert(mode)

    @staticmethod
    def _embed_packet(image: Image.Image, packet: bytes) -> None:
        """Write packet bits sequentially into the first three pixel channels."""
        bit_buffer = BitBuffer(packet)
        bit_iterator = iter(bit_buffer)
        pixels = image.load()

        for y in range(image.height):
            for x in range(image.width):
                channels = list(pixels[x, y])
                changed = False
                for channel_index in range(3):
                    try:
                        secret_bit = next(bit_iterator)
                    except StopIteration:
                        if changed:
                            pixels[x, y] = tuple(channels)
                        return
                    channels[channel_index] = (
                        channels[channel_index] & 0b11111110
                    ) | secret_bit
                    changed = True
                pixels[x, y] = tuple(channels)

    @staticmethod
    def _iter_lsb_bits(image: Image.Image) -> Iterator[int]:
        """Yield RGB least-significant bits in row-major order."""
        pixels = image.load()
        for y in range(image.height):
            for x in range(image.width):
                pixel = pixels[x, y]
                for channel_index in range(3):
                    yield pixel[channel_index] & 1

    @staticmethod
    def _read_bytes(bits: Iterator[int], byte_count: int) -> bytes:
        """Read an exact number of bytes from a bit iterator."""
        buffer = BitBuffer()
        try:
            for _ in range(byte_count * 8):
                buffer.append_bit(next(bits))
        except StopIteration as exc:
            raise CorruptPayloadError(
                "The image ended before the payload was complete."
            ) from exc
        return buffer.extract_bytes()

    @classmethod
    def _decode_legacy_image(cls, image: Image.Image) -> str:
        """Decode the former eight-zero-bit terminated format."""
        result = bytearray()
        byte_value = 0
        bit_count = 0

        for bit in cls._iter_lsb_bits(image):
            byte_value = (byte_value << 1) | bit
            bit_count += 1
            if bit_count == 8:
                if byte_value == 0:
                    try:
                        return bytes(result).decode("utf-8")
                    except UnicodeDecodeError:
                        return bytes(result).decode("latin-1")
                result.append(byte_value)
                byte_value = 0
                bit_count = 0

        raise NoHiddenMessageError(
            "No terminator was found in this legacy stego image."
        )

    @staticmethod
    def _existing_path(image_path: str | os.PathLike[str], label: str) -> Path:
        path = Path(image_path).expanduser()
        if not path.is_file():
            raise FileNotFoundError(f"{label} not found: {path}")
        return path
