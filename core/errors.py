"""Domain-specific exceptions with messages suitable for the user interface."""


class SteganographyError(Exception):
    """Base class for expected steganography failures."""


class NoHiddenMessageError(SteganographyError):
    """Raised when an image does not contain a recognised payload header."""


class CorruptPayloadError(SteganographyError):
    """Raised when embedded data is incomplete or fails its integrity check."""


class PasswordRequiredError(SteganographyError):
    """Raised when encrypted content is decoded without a password."""


class InvalidPasswordError(SteganographyError):
    """Raised when authenticated decryption fails."""


class WeakPasswordError(SteganographyError):
    """Raised when a password does not meet the minimum length."""


class UnsupportedImageError(SteganographyError):
    """Raised when a carrier or output format is unsuitable."""


class UnsafeArchiveError(CorruptPayloadError):
    """Raised when a folder payload is unsafe to extract."""
