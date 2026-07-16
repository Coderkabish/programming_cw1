"""Integration and boundary tests for the LSB algorithm."""

from pathlib import Path
import struct
import zlib

import pytest
from PIL import Image

from core.bit_manipulation import BitBuffer
from core.content import PayloadContent, PayloadKind
from core.errors import CorruptPayloadError, NoHiddenMessageError, UnsupportedImageError
from core.lsb_stego import LSBSteganography
from core.payload import (
    CHECKSUM_SIZE,
    HEADER_SIZE,
    LEGACY_VERSION,
    NONCE_SIZE,
    SALT_SIZE,
    PayloadCodec,
    PayloadHeader,
)


def embed_raw_bytes(image: Image.Image, data: bytes) -> None:
    """Test helper that writes bytes using the same public LSB convention."""
    pixels = image.load()
    bits = iter(BitBuffer(data))
    for y in range(image.height):
        for x in range(image.width):
            channels = list(pixels[x, y])
            for channel in range(3):
                try:
                    bit = next(bits)
                except StopIteration:
                    pixels[x, y] = tuple(channels)
                    return
                channels[channel] = (channels[channel] & ~1) | bit
            pixels[x, y] = tuple(channels)


@pytest.fixture
def carrier(tmp_path: Path) -> Path:
    path = tmp_path / "carrier.png"
    Image.new("RGB", (64, 64), color=(72, 98, 140)).save(path)
    return path


def test_inspect_capacity_and_plain_unicode_round_trip(carrier: Path, tmp_path: Path):
    output = tmp_path / "encoded.png"
    info = LSBSteganography.inspect_image(carrier)
    assert (info.width, info.height, info.mode, info.image_format) == (
        64,
        64,
        "RGB",
        "PNG",
    )
    assert info.capacity_bytes == 1536
    assert info.message_capacity(False) == LSBSteganography.max_message_bytes(carrier)

    message = "Meet at 10:30 — पोखरा"
    assert LSBSteganography.encode(carrier, message, output)
    assert LSBSteganography.decode(output) == message

    payload = LSBSteganography.inspect_payload(output)
    assert not payload.encrypted
    assert payload.message_bytes == len(message.encode("utf-8"))
    assert payload.packet_bytes <= info.capacity_bytes


def test_encrypted_round_trip_and_wrong_password(carrier: Path, tmp_path: Path):
    output = tmp_path / "encrypted.png"
    password = "safe password"
    LSBSteganography.encode(carrier, "classified", output, password=password)
    assert LSBSteganography.inspect_payload(output).encrypted
    assert LSBSteganography.decode(output, password=password) == "classified"

    with pytest.raises(Exception, match="incorrect|encrypted"):
        LSBSteganography.decode(output, password="wrong password")


def test_binary_file_round_trip_inspection_and_extraction(
    carrier: Path, tmp_path: Path
):
    source = tmp_path / "evidence.bin"
    source.write_bytes(bytes(range(200)))
    output = tmp_path / "file_payload.png"
    assert LSBSteganography.encode_file(carrier, source, output)

    info = LSBSteganography.inspect_payload(output)
    assert info.kind is PayloadKind.FILE
    assert info.message_bytes == info.stored_bytes
    assert LSBSteganography.max_content_bytes(
        carrier, name=source.name
    ) < LSBSteganography.max_message_bytes(carrier)

    decoded = LSBSteganography.decode_payload(output)
    assert decoded == PayloadContent(PayloadKind.FILE, source.name, source.read_bytes())
    extracted = decoded.save_to(tmp_path / "extracted")
    assert extracted.read_bytes() == source.read_bytes()
    with pytest.raises(ValueError, match="not text"):
        LSBSteganography.decode(output)


def test_folder_round_trip_with_encryption(carrier: Path, tmp_path: Path):
    source = tmp_path / "project"
    (source / "nested").mkdir(parents=True)
    (source / "empty").mkdir()
    (source / "readme.txt").write_text("folder payload")
    (source / "nested" / "raw.bin").write_bytes(b"\x00\xff")
    output = tmp_path / "folder_payload.png"

    assert LSBSteganography.encode_folder(
        carrier, source, output, password="folder password"
    )
    assert LSBSteganography.inspect_payload(output).kind is PayloadKind.FOLDER
    decoded = LSBSteganography.decode_payload(output, password="folder password")
    restored = decoded.save_to(tmp_path / "restored")
    assert (restored / "readme.txt").read_text() == "folder payload"
    assert (restored / "nested" / "raw.bin").read_bytes() == b"\x00\xff"
    assert (restored / "empty").is_dir()


def test_alpha_is_preserved_and_bmp_output_is_supported(tmp_path: Path):
    rgba_path = tmp_path / "alpha.png"
    Image.new("RGBA", (40, 40), color=(10, 20, 30, 77)).save(rgba_path)
    png_output = tmp_path / "alpha_encoded.png"
    LSBSteganography.encode(rgba_path, "alpha", png_output)
    with Image.open(png_output) as encoded:
        assert encoded.mode == "RGBA"
        pixels = encoded.load()
        assert {
            pixels[x, y][3] for y in range(encoded.height) for x in range(encoded.width)
        } == {77}

    bmp_output = tmp_path / "encoded.bmp"
    LSBSteganography.encode(rgba_path, "bitmap", bmp_output)
    with Image.open(bmp_output) as encoded_bmp:
        assert encoded_bmp.mode == "RGB"
    assert LSBSteganography.decode(bmp_output) == "bitmap"


def test_exact_capacity_succeeds_and_one_byte_more_fails(tmp_path: Path):
    carrier = tmp_path / "exact.png"
    Image.new("RGB", (20, 20), color="navy").save(carrier)
    maximum = LSBSteganography.max_message_bytes(carrier)
    exact_output = tmp_path / "exact_out.png"
    message = "A" * maximum
    LSBSteganography.encode(carrier, message, exact_output)
    assert LSBSteganography.decode(exact_output) == message

    with pytest.raises(ValueError, match="too large"):
        LSBSteganography.encode(carrier, message + "B", tmp_path / "too_large.png")


def test_unrecognised_corrupt_and_tiny_images_fail_cleanly(
    carrier: Path, tmp_path: Path
):
    with pytest.raises(NoHiddenMessageError):
        LSBSteganography.decode(carrier)

    tiny = tmp_path / "tiny.png"
    Image.new("RGB", (1, 1), color="white").save(tiny)
    with pytest.raises(CorruptPayloadError, match="ended"):
        LSBSteganography.decode(tiny)

    encoded = tmp_path / "tampered.png"
    LSBSteganography.encode(carrier, "detect tampering", encoded)
    with Image.open(encoded) as source:
        changed = source.copy()
    pixels = changed.load()
    payload_bit_index = 38 * 8 + 3
    pixel_index, channel = divmod(payload_bit_index, 3)
    x, y = pixel_index % changed.width, pixel_index // changed.width
    values = list(pixels[x, y])
    values[channel] ^= 1
    pixels[x, y] = tuple(values)
    changed.save(encoded)
    changed.close()
    with pytest.raises(CorruptPayloadError, match="integrity"):
        LSBSteganography.decode(encoded)


def test_legacy_decoder_is_explicit_and_compatible(tmp_path: Path):
    path = tmp_path / "legacy.png"
    image = Image.new("RGB", (40, 40), color=(120, 121, 122))
    embed_raw_bytes(image, b"old message\x00")
    image.save(path)

    with pytest.raises(NoHiddenMessageError):
        LSBSteganography.decode(path)
    assert LSBSteganography.decode(path, allow_legacy=True) == "old message"
    assert LSBSteganography.decode_legacy(path) == "old message"


def test_version_one_packet_embedded_in_an_image_remains_compatible(tmp_path: Path):
    path = tmp_path / "version1.png"
    image = Image.new("RGB", (40, 40), color=(90, 110, 130))
    plaintext = b"version one packet"
    header = PayloadHeader(
        LEGACY_VERSION,
        0,
        len(plaintext) + CHECKSUM_SIZE,
        bytes(SALT_SIZE),
        bytes(NONCE_SIZE),
    )
    packet = (
        header.to_bytes()
        + plaintext
        + struct.pack(">I", zlib.crc32(plaintext) & 0xFFFFFFFF)
    )
    embed_raw_bytes(image, packet)
    image.save(path)
    assert LSBSteganography.decode(path) == "version one packet"


def test_invalid_paths_files_and_output_formats(carrier: Path, tmp_path: Path):
    missing = tmp_path / "missing.png"
    with pytest.raises(FileNotFoundError):
        LSBSteganography.inspect_image(missing)
    with pytest.raises(FileNotFoundError):
        LSBSteganography.decode(missing)
    with pytest.raises(UnsupportedImageError, match="PNG or BMP"):
        LSBSteganography.encode(carrier, "message", tmp_path / "lossy.jpg")

    text_file = tmp_path / "not_an_image.png"
    text_file.write_text("not an image", encoding="utf-8")
    with pytest.raises(UnsupportedImageError, match="readable image"):
        LSBSteganography.inspect_image(text_file)
    with pytest.raises(UnsupportedImageError, match="readable image"):
        LSBSteganography.encode(text_file, "message", tmp_path / "out.png")
    with pytest.raises(UnsupportedImageError, match="readable image"):
        LSBSteganography.decode(text_file)
    with pytest.raises(UnsupportedImageError, match="readable image"):
        LSBSteganography.decode_legacy(text_file)


def test_legacy_without_terminator_is_rejected(tmp_path: Path):
    path = tmp_path / "unterminated.png"
    Image.new("RGB", (8, 8), color=(255, 255, 255)).save(path)
    with pytest.raises(NoHiddenMessageError, match="terminator"):
        LSBSteganography.decode_legacy(path)


def test_legacy_non_utf8_falls_back_to_single_byte_text(tmp_path: Path):
    path = tmp_path / "latin1.png"
    image = Image.new("RGB", (20, 20), color=(20, 40, 60))
    embed_raw_bytes(image, b"\xff\x00")
    image.save(path)
    assert LSBSteganography.decode_legacy(path) == "ÿ"


def test_impossible_header_lengths_are_rejected_by_decode_and_inspection(
    tmp_path: Path,
):
    path = tmp_path / "bad_length.png"
    image = Image.new("RGB", (20, 20), color=(60, 80, 100))
    packet = bytearray(PayloadCodec.pack("small"))
    packet[6:10] = struct.pack(">I", 10_000)
    embed_raw_bytes(image, bytes(packet[:HEADER_SIZE]))
    image.save(path)

    with pytest.raises(CorruptPayloadError, match="exceeds"):
        LSBSteganography.decode(path)
    with pytest.raises(CorruptPayloadError, match="exceeds"):
        LSBSteganography.inspect_payload(path)


def test_defensive_image_and_atomic_write_failures(
    monkeypatch, carrier: Path, tmp_path: Path
):
    import core.lsb_stego as stego_module

    class EmptyImage:
        size = (0, 0)
        mode = "RGB"
        format = "PNG"

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

    original_open = stego_module.Image.open
    monkeypatch.setattr(stego_module.Image, "open", lambda _path: EmptyImage())
    with pytest.raises(UnsupportedImageError, match="no pixels"):
        LSBSteganography.inspect_image(carrier)

    def fail_open(_path):
        raise OSError("simulated read failure")

    monkeypatch.setattr(stego_module.Image, "open", fail_open)
    with pytest.raises(UnsupportedImageError, match="could not be opened"):
        LSBSteganography.inspect_image(carrier)
    with pytest.raises(UnsupportedImageError, match="could not be processed"):
        LSBSteganography.encode(carrier, "message", tmp_path / "failed.png")
    with pytest.raises(UnsupportedImageError, match="could not be processed"):
        LSBSteganography.decode(carrier)
    with pytest.raises(UnsupportedImageError, match="readable image"):
        LSBSteganography.inspect_payload(carrier)

    monkeypatch.setattr(stego_module.Image, "open", original_open)

    def fail_replace(_source, _destination):
        raise OSError("simulated atomic replace failure")

    monkeypatch.setattr(stego_module.os, "replace", fail_replace)
    with pytest.raises(OSError, match="atomic replace"):
        LSBSteganography.encode(carrier, "message", tmp_path / "atomic.png")
    assert not list(tmp_path.glob(".atomic-*"))
