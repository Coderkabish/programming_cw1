"""Tests for typed versioning, integrity checks, and password encryption."""

import hashlib
import struct
import zlib

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from core.content import PayloadContent, PayloadKind
from core.errors import (
    CorruptPayloadError,
    InvalidPasswordError,
    NoHiddenMessageError,
    PasswordRequiredError,
    WeakPasswordError,
)
from core.payload import (
    AUTH_TAG_SIZE,
    CHECKSUM_SIZE,
    ENVELOPE_SIZE,
    FLAG_ENCRYPTED,
    FLAG_FILE,
    FLAG_FOLDER,
    HEADER_SIZE,
    LEGACY_VERSION,
    MAGIC,
    NONCE_SIZE,
    PBKDF2_ITERATIONS,
    SALT_SIZE,
    VERSION,
    PayloadCodec,
    PayloadHeader,
)


def unpack_packet(packet: bytes, password: str | None = None) -> PayloadContent:
    header = PayloadHeader.from_bytes(packet[:HEADER_SIZE])
    return PayloadCodec.unpack_content(header, packet[HEADER_SIZE:], password)


def protect_plain(envelope: bytes, flags: int = 0) -> tuple[PayloadHeader, bytes]:
    header = PayloadHeader(
        VERSION,
        flags,
        len(envelope) + CHECKSUM_SIZE,
        bytes(SALT_SIZE),
        bytes(NONCE_SIZE),
    )
    checksum = struct.pack(">I", zlib.crc32(header.to_bytes() + envelope) & 0xFFFFFFFF)
    return header, envelope + checksum


def test_plain_text_round_trip_and_metadata():
    message = "Unicode payload: काठमाडौँ"
    packet = PayloadCodec.pack(message)
    header = PayloadHeader.from_bytes(packet[:HEADER_SIZE])
    assert not header.encrypted
    assert header.version == VERSION
    assert header.kind is PayloadKind.TEXT
    assert header.packet_length == len(packet)
    assert header.payload_length == (
        len(message.encode("utf-8")) + ENVELOPE_SIZE + CHECKSUM_SIZE
    )
    assert PayloadCodec.unpack(header, packet[HEADER_SIZE:]) == message
    assert unpack_packet(packet) == PayloadContent.from_text(message)


@pytest.mark.parametrize(
    "content",
    [
        PayloadContent(PayloadKind.FILE, "evidence.bin", b"\x00\xff\x10"),
        PayloadContent(PayloadKind.FOLDER, "case-files", b"PK archive bytes"),
    ],
)
def test_binary_content_round_trip_plain_and_encrypted(content):
    plain = PayloadCodec.pack_content(content)
    plain_header = PayloadHeader.from_bytes(plain[:HEADER_SIZE])
    assert plain_header.kind is content.kind
    assert unpack_packet(plain) == content

    encrypted = PayloadCodec.pack_content(content, "correct horse battery staple")
    encrypted_header = PayloadHeader.from_bytes(encrypted[:HEADER_SIZE])
    assert encrypted_header.kind is content.kind
    assert encrypted_header.encrypted
    assert unpack_packet(encrypted, "correct horse battery staple") == content
    with pytest.raises(ValueError, match="not text"):
        PayloadCodec.unpack(plain_header, plain[HEADER_SIZE:])


def test_encrypted_text_requires_correct_password_and_randomises_packet():
    password = "correct horse battery staple"
    first = PayloadCodec.pack("classified", password)
    second = PayloadCodec.pack("classified", password)
    header = PayloadHeader.from_bytes(first[:HEADER_SIZE])
    assert header.encrypted
    assert header.flags == FLAG_ENCRYPTED
    assert first != second
    assert PayloadCodec.unpack(header, first[HEADER_SIZE:], password) == "classified"

    with pytest.raises(PasswordRequiredError):
        PayloadCodec.unpack(header, first[HEADER_SIZE:])
    with pytest.raises(InvalidPasswordError):
        PayloadCodec.unpack(header, first[HEADER_SIZE:], "incorrect password")


def test_version_one_plain_and_encrypted_text_remain_compatible():
    plaintext = "previous format".encode()
    plain_header = PayloadHeader(
        LEGACY_VERSION,
        0,
        len(plaintext) + CHECKSUM_SIZE,
        bytes(SALT_SIZE),
        bytes(NONCE_SIZE),
    )
    checksum = struct.pack(">I", zlib.crc32(plaintext) & 0xFFFFFFFF)
    plain = PayloadCodec.unpack_content(plain_header, plaintext + checksum)
    assert plain.to_text() == "previous format"

    password = "legacy password"
    salt = b"s" * SALT_SIZE
    nonce = b"n" * NONCE_SIZE
    encrypted_header = PayloadHeader(
        LEGACY_VERSION,
        FLAG_ENCRYPTED,
        len(plaintext) + AUTH_TAG_SIZE,
        salt,
        nonce,
    )
    key = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode(),
        salt,
        PBKDF2_ITERATIONS,
        dklen=32,
    )
    encrypted = AESGCM(key).encrypt(nonce, plaintext, encrypted_header.to_bytes())
    restored = PayloadCodec.unpack_content(encrypted_header, encrypted, password)
    assert restored.to_text() == "previous format"


def test_password_policy_and_input_types():
    with pytest.raises(WeakPasswordError, match="at least"):
        PayloadCodec.pack("secret", "short")
    with pytest.raises(TypeError, match="password must be text"):
        PayloadCodec.pack("secret", 123)
    with pytest.raises(TypeError, match="message must be text"):
        PayloadCodec.pack(b"not text")
    with pytest.raises(TypeError, match="PayloadContent"):
        PayloadCodec.pack_content(b"not content")
    assert PayloadCodec.encryption_available()
    assert PayloadCodec.overhead(True, "file.bin") > PayloadCodec.overhead(False)


def test_checksum_and_payload_length_detect_damage():
    packet = bytearray(PayloadCodec.pack("integrity"))
    header = PayloadHeader.from_bytes(bytes(packet[:HEADER_SIZE]))
    packet[-1] ^= 1
    with pytest.raises(CorruptPayloadError, match="integrity"):
        PayloadCodec.unpack(header, bytes(packet[HEADER_SIZE:]))
    with pytest.raises(CorruptPayloadError, match="incomplete"):
        PayloadCodec.unpack(header, bytes(packet[HEADER_SIZE:-2]))

    short_header = PayloadHeader(VERSION, 0, 2, bytes(16), bytes(12))
    with pytest.raises(CorruptPayloadError, match="checksum"):
        PayloadCodec.unpack_content(short_header, b"ab")


@pytest.mark.parametrize(
    ("envelope", "flags", "message"),
    [
        (b"short", 0, "envelope"),
        (struct.pack(">BIQ", 0, 0, 99), 0, "lengths"),
        (struct.pack(">BIQ", 9, 0, 0), 0, "unknown"),
        (struct.pack(">BIQ", 1, 1, 0) + b"x", 0, "does not match"),
        (struct.pack(">BIQ", 1, 1, 0) + b"\xff", FLAG_FILE, "UTF-8"),
        (struct.pack(">BIQ", 1, 3, 0) + b"../", FLAG_FILE, "path"),
    ],
)
def test_invalid_typed_envelopes_are_rejected(envelope, flags, message):
    header, protected = protect_plain(envelope, flags)
    with pytest.raises((CorruptPayloadError, ValueError), match=message):
        PayloadCodec.unpack_content(header, protected)


@pytest.mark.parametrize(
    ("data", "error"),
    [
        (b"short", CorruptPayloadError),
        (b"NOPE" + bytes(HEADER_SIZE - 4), NoHiddenMessageError),
        (MAGIC + bytes([VERSION + 1]) + bytes(HEADER_SIZE - 5), CorruptPayloadError),
        (
            MAGIC
            + bytes([VERSION, 0b10000000])
            + struct.pack(">I", 4)
            + bytes(SALT_SIZE + NONCE_SIZE),
            CorruptPayloadError,
        ),
        (
            MAGIC
            + bytes([VERSION, 0])
            + struct.pack(">I", 0)
            + bytes(SALT_SIZE + NONCE_SIZE),
            CorruptPayloadError,
        ),
        (
            MAGIC
            + bytes([LEGACY_VERSION, FLAG_FILE])
            + struct.pack(">I", 4)
            + bytes(SALT_SIZE + NONCE_SIZE),
            CorruptPayloadError,
        ),
        (
            MAGIC
            + bytes([VERSION, FLAG_FILE | FLAG_FOLDER])
            + struct.pack(">I", 4)
            + bytes(SALT_SIZE + NONCE_SIZE),
            CorruptPayloadError,
        ),
    ],
)
def test_invalid_headers_are_rejected(data, error):
    with pytest.raises(error):
        PayloadHeader.from_bytes(data)


def test_header_properties_kind_and_serialization():
    header = PayloadHeader(VERSION, FLAG_FOLDER, 4, bytes(SALT_SIZE), bytes(NONCE_SIZE))
    assert not header.encrypted
    assert header.kind is PayloadKind.FOLDER
    assert header.packet_length == HEADER_SIZE + 4
    assert PayloadHeader.from_bytes(header.to_bytes()) == header

    invalid = PayloadHeader(
        VERSION, FLAG_FILE | FLAG_FOLDER, 4, bytes(SALT_SIZE), bytes(NONCE_SIZE)
    )
    with pytest.raises(CorruptPayloadError, match="content type"):
        _ = invalid.kind


def test_missing_encryption_dependency_fails_with_installation_message(monkeypatch):
    import core.payload as payload_module

    encrypted = PayloadCodec.pack("message", "long enough password")
    header = PayloadHeader.from_bytes(encrypted[:HEADER_SIZE])
    monkeypatch.setattr(payload_module, "AESGCM", None)

    assert not PayloadCodec.encryption_available()
    with pytest.raises(RuntimeError, match="cryptography"):
        PayloadCodec.pack("message", "long enough password")
    with pytest.raises(RuntimeError, match="cryptography"):
        PayloadCodec.unpack(header, encrypted[HEADER_SIZE:], "long enough password")
