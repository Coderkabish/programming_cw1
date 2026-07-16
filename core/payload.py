"""Versioned, typed, and integrity-checked payload format for stego images."""

from __future__ import annotations

import hashlib
import os
import struct
import zlib
from dataclasses import dataclass

try:
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
except ImportError:  # pragma: no cover - exercised only in incomplete installs
    InvalidTag = Exception
    AESGCM = None

from core.content import MAX_CONTENT_SIZE, PayloadContent, PayloadKind
from core.errors import (
    CorruptPayloadError,
    InvalidPasswordError,
    NoHiddenMessageError,
    PasswordRequiredError,
    WeakPasswordError,
)

MAGIC = b"STG2"
LEGACY_VERSION = 1
VERSION = 2
SUPPORTED_VERSIONS = {LEGACY_VERSION, VERSION}
FLAG_ENCRYPTED = 0b00000001
FLAG_FILE = 0b00000010
FLAG_FOLDER = 0b00000100
FLAG_KIND_MASK = FLAG_FILE | FLAG_FOLDER
KNOWN_FLAGS = FLAG_ENCRYPTED | FLAG_KIND_MASK
SALT_SIZE = 16
NONCE_SIZE = 12
CHECKSUM_SIZE = 4
AUTH_TAG_SIZE = 16
MIN_PASSWORD_LENGTH = 8
PBKDF2_ITERATIONS = 600_000
MAX_PAYLOAD_SIZE = MAX_CONTENT_SIZE + 8192

_HEADER = struct.Struct(">4sBBI16s12s")
_ENVELOPE = struct.Struct(">BIQ")
HEADER_SIZE = _HEADER.size
ENVELOPE_SIZE = _ENVELOPE.size


@dataclass(frozen=True, slots=True)
class PayloadHeader:
    """Metadata stored before every embedded payload."""

    version: int
    flags: int
    payload_length: int
    salt: bytes
    nonce: bytes

    @property
    def encrypted(self) -> bool:
        """Return whether authenticated encryption is enabled."""
        return bool(self.flags & FLAG_ENCRYPTED)

    @property
    def kind(self) -> PayloadKind:
        """Return the content type encoded in the header flags."""
        if self.version == LEGACY_VERSION:
            return PayloadKind.TEXT
        kind_flags = self.flags & FLAG_KIND_MASK
        mapping = {
            0: PayloadKind.TEXT,
            FLAG_FILE: PayloadKind.FILE,
            FLAG_FOLDER: PayloadKind.FOLDER,
        }
        try:
            return mapping[kind_flags]
        except KeyError as exc:
            raise CorruptPayloadError(
                "The payload contains an invalid content type."
            ) from exc

    @property
    def packet_length(self) -> int:
        """Return header and protected body length in bytes."""
        return HEADER_SIZE + self.payload_length

    def to_bytes(self) -> bytes:
        """Serialize the fixed-size header."""
        return _HEADER.pack(
            MAGIC,
            self.version,
            self.flags,
            self.payload_length,
            self.salt,
            self.nonce,
        )

    @classmethod
    def from_bytes(cls, data: bytes) -> "PayloadHeader":
        """Validate and parse a fixed-size header."""
        if len(data) != HEADER_SIZE:
            raise CorruptPayloadError("The embedded header is incomplete.")

        magic, version, flags, payload_length, salt, nonce = _HEADER.unpack(data)
        if magic != MAGIC:
            raise NoHiddenMessageError(
                "This image does not contain a CipherCanvas payload."
            )
        if version not in SUPPORTED_VERSIONS:
            raise CorruptPayloadError(
                f"Payload version {version} is not supported by this application."
            )
        if flags & ~KNOWN_FLAGS:
            raise CorruptPayloadError("The payload contains unsupported feature flags.")
        if version == LEGACY_VERSION and flags & FLAG_KIND_MASK:
            raise CorruptPayloadError(
                "A version 1 payload cannot contain binary content."
            )
        if version == VERSION and flags & FLAG_KIND_MASK == FLAG_KIND_MASK:
            raise CorruptPayloadError("The payload contains an invalid content type.")
        if payload_length <= 0 or payload_length > MAX_PAYLOAD_SIZE:
            raise CorruptPayloadError("The payload length is invalid.")

        header = cls(version, flags, payload_length, salt, nonce)
        _ = header.kind
        return header


class PayloadCodec:
    """Create and validate text, file, and folder payload packets."""

    @staticmethod
    def encryption_available() -> bool:
        """Return whether the encryption dependency is installed."""
        return AESGCM is not None

    @staticmethod
    def overhead(encrypted: bool, name: str = "") -> int:
        """Return current-format bytes unavailable to the content body."""
        return (
            HEADER_SIZE
            + ENVELOPE_SIZE
            + len(name.encode("utf-8"))
            + (AUTH_TAG_SIZE if encrypted else CHECKSUM_SIZE)
        )

    @classmethod
    def pack(cls, message: str, password: str | None = None) -> bytes:
        """Compatibility wrapper that creates a current-format text packet."""
        return cls.pack_content(PayloadContent.from_text(message), password)

    @classmethod
    def pack_content(
        cls, content: PayloadContent, password: str | None = None
    ) -> bytes:
        """Serialize typed binary content with CRC32 or AES-256-GCM."""
        if not isinstance(content, PayloadContent):
            raise TypeError("Content must be a PayloadContent instance.")
        plaintext = cls._serialize_content(content)
        flags = cls._kind_flag(content.kind)

        if password is not None:
            cls._validate_password(password)
            if AESGCM is None:
                raise RuntimeError(
                    "Encryption support is unavailable. Install the cryptography package."
                )
            salt = os.urandom(SALT_SIZE)
            nonce = os.urandom(NONCE_SIZE)
            header = PayloadHeader(
                VERSION,
                flags | FLAG_ENCRYPTED,
                len(plaintext) + AUTH_TAG_SIZE,
                salt,
                nonce,
            )
            header_bytes = header.to_bytes()
            key = cls._derive_key(password, salt)
            protected = AESGCM(key).encrypt(nonce, plaintext, header_bytes)
            return header_bytes + protected

        header = PayloadHeader(
            VERSION,
            flags,
            len(plaintext) + CHECKSUM_SIZE,
            bytes(SALT_SIZE),
            bytes(NONCE_SIZE),
        )
        header_bytes = header.to_bytes()
        checksum = struct.pack(">I", zlib.crc32(header_bytes + plaintext) & 0xFFFFFFFF)
        return header_bytes + plaintext + checksum

    @classmethod
    def unpack(
        cls,
        header: PayloadHeader,
        payload: bytes,
        password: str | None = None,
    ) -> str:
        """Compatibility wrapper that returns text from a text payload."""
        return cls.unpack_content(header, payload, password).to_text()

    @classmethod
    def unpack_content(
        cls,
        header: PayloadHeader,
        payload: bytes,
        password: str | None = None,
    ) -> PayloadContent:
        """Authenticate and reconstruct typed binary content."""
        if len(payload) != header.payload_length:
            raise CorruptPayloadError("The embedded payload is incomplete.")

        plaintext = cls._unprotect(header, payload, password)
        if header.version == LEGACY_VERSION:
            return PayloadContent(PayloadKind.TEXT, "", plaintext)
        return cls._deserialize_content(header, plaintext)

    @classmethod
    def _unprotect(
        cls,
        header: PayloadHeader,
        payload: bytes,
        password: str | None,
    ) -> bytes:
        if header.encrypted:
            if password is None or not password:
                raise PasswordRequiredError(
                    "This payload is encrypted. Enter the password to decode it."
                )
            if AESGCM is None:
                raise RuntimeError(
                    "Encryption support is unavailable. Install the cryptography package."
                )
            key = cls._derive_key(password, header.salt)
            try:
                return AESGCM(key).decrypt(header.nonce, payload, header.to_bytes())
            except InvalidTag as exc:
                raise InvalidPasswordError(
                    "The password is incorrect or the encrypted payload was changed."
                ) from exc

        if len(payload) < CHECKSUM_SIZE:
            raise CorruptPayloadError("The payload checksum is missing.")
        plaintext, checksum_bytes = payload[:-CHECKSUM_SIZE], payload[-CHECKSUM_SIZE:]
        expected = struct.unpack(">I", checksum_bytes)[0]
        checksum_data = (
            plaintext
            if header.version == LEGACY_VERSION
            else header.to_bytes() + plaintext
        )
        actual = zlib.crc32(checksum_data) & 0xFFFFFFFF
        if actual != expected:
            raise CorruptPayloadError("The hidden payload failed its integrity check.")
        return plaintext

    @staticmethod
    def _serialize_content(content: PayloadContent) -> bytes:
        name = content.name.encode("utf-8")
        return (
            _ENVELOPE.pack(content.kind.value, len(name), len(content.data))
            + name
            + content.data
        )

    @staticmethod
    def _deserialize_content(header: PayloadHeader, plaintext: bytes) -> PayloadContent:
        if len(plaintext) < ENVELOPE_SIZE:
            raise CorruptPayloadError("The typed payload envelope is incomplete.")
        kind_value, name_length, data_length = _ENVELOPE.unpack(
            plaintext[:ENVELOPE_SIZE]
        )
        expected_length = ENVELOPE_SIZE + name_length + data_length
        if expected_length != len(plaintext):
            raise CorruptPayloadError("The typed payload lengths are inconsistent.")
        try:
            kind = PayloadKind(kind_value)
        except ValueError as exc:
            raise CorruptPayloadError(
                "The typed payload has an unknown content type."
            ) from exc
        if kind is not header.kind:
            raise CorruptPayloadError(
                "The payload content type does not match its header."
            )
        name_bytes = plaintext[ENVELOPE_SIZE : ENVELOPE_SIZE + name_length]
        try:
            name = name_bytes.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise CorruptPayloadError(
                "The embedded item name is not valid UTF-8."
            ) from exc
        data = plaintext[ENVELOPE_SIZE + name_length :]
        return PayloadContent(kind, name, data)

    @staticmethod
    def _kind_flag(kind: PayloadKind) -> int:
        return {
            PayloadKind.TEXT: 0,
            PayloadKind.FILE: FLAG_FILE,
            PayloadKind.FOLDER: FLAG_FOLDER,
        }[kind]

    @staticmethod
    def _validate_password(password: str) -> None:
        if not isinstance(password, str):
            raise TypeError("The password must be text.")
        if len(password) < MIN_PASSWORD_LENGTH:
            raise WeakPasswordError(
                f"Use a password with at least {MIN_PASSWORD_LENGTH} characters."
            )

    @staticmethod
    def _derive_key(password: str, salt: bytes) -> bytes:
        """Derive a 256-bit key using PBKDF2-HMAC-SHA256."""
        return hashlib.pbkdf2_hmac(
            "sha256",
            password.encode("utf-8"),
            salt,
            PBKDF2_ITERATIONS,
            dklen=32,
        )
