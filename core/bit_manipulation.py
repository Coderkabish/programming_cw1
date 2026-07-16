"""Custom bit-level data structures used by the steganography algorithm."""

from __future__ import annotations

from collections.abc import Iterable, Iterator


class BitBuffer:
    """Store bytes as individual bits without using ``bin`` or format helpers.

    The class deliberately performs the byte/bit conversion with shifts and
    masks.  This keeps the core algorithm visible and testable while still
    supporting full UTF-8 text instead of only ASCII characters.
    """

    def __init__(self, data: str | bytes | bytearray | memoryview = b"") -> None:
        self.bits: list[int] = []
        self.data_string = data if isinstance(data, str) else ""

        if isinstance(data, str):
            self.extend_bytes(data.encode("utf-8"))
        elif isinstance(data, (bytes, bytearray, memoryview)):
            self.extend_bytes(bytes(data))
        else:
            raise TypeError("BitBuffer data must be text or bytes.")

    def extend_bytes(self, data: bytes) -> None:
        """Append every bit in *data* from most to least significant."""
        for byte_value in data:
            for shift in range(7, -1, -1):
                self.bits.append((byte_value >> shift) & 1)

    def append_bit(self, bit: int) -> None:
        """Append a single binary digit."""
        if not isinstance(bit, int) or bit not in (0, 1):
            raise ValueError("Only the integer 0 or 1 can be appended.")
        self.bits.append(bit)

    def append_bits(self, bits: Iterable[int]) -> None:
        """Append several validated binary digits."""
        for bit in bits:
            self.append_bit(bit)

    def get_bits(self) -> list[int]:
        """Return a copy so callers cannot accidentally corrupt the buffer."""
        return self.bits.copy()

    def extract_bytes(self, *, pad: bool = False) -> bytes:
        """Rebuild bytes from the stored bits.

        Args:
            pad: Add zero bits to the final incomplete byte when true.

        Raises:
            ValueError: If an incomplete byte is present and ``pad`` is false.
        """
        remainder = len(self.bits) % 8
        if remainder and not pad:
            raise ValueError("The buffer does not contain a whole number of bytes.")

        bit_count = len(self.bits) + ((8 - remainder) % 8 if pad else 0)
        result = bytearray()

        for offset in range(0, bit_count, 8):
            byte_value = 0
            for index in range(8):
                position = offset + index
                bit = self.bits[position] if position < len(self.bits) else 0
                byte_value = (byte_value << 1) | bit
            result.append(byte_value)

        return bytes(result)

    def extract_string(
        self,
        *,
        encoding: str = "utf-8",
        errors: str = "strict",
        stop_at_null: bool = True,
    ) -> str:
        """Decode the buffer into text, optionally stopping at a null byte."""
        data = self.extract_bytes(pad=True)
        if stop_at_null:
            null_index = data.find(b"\x00")
            if null_index >= 0:
                data = data[:null_index]

        self.data_string = data.decode(encoding, errors=errors)
        return self.data_string

    def __iter__(self) -> Iterator[int]:
        """Iterate over stored bits in insertion order."""
        return iter(self.bits)

    def __len__(self) -> int:
        """Return the number of stored bits."""
        return len(self.bits)
