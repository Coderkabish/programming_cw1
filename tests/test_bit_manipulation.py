"""Tests for the custom BitBuffer data structure."""

import pytest

from core.bit_manipulation import BitBuffer


def test_known_byte_uses_expected_bit_order():
    assert BitBuffer("A").get_bits() == [0, 1, 0, 0, 0, 0, 0, 1]


def test_utf8_and_raw_bytes_round_trip():
    message = "नमस्ते • secret"
    text_buffer = BitBuffer(message)
    assert text_buffer.extract_string(stop_at_null=False) == message

    raw = bytes(range(32))
    assert BitBuffer(raw).extract_bytes() == raw
    assert BitBuffer(bytearray(raw)).extract_bytes() == raw
    assert BitBuffer(memoryview(raw)).extract_bytes() == raw


def test_append_iterate_length_and_defensive_copy():
    buffer = BitBuffer()
    buffer.append_bits([0, 1, 1, 0, 0, 0, 1, 0])
    assert list(buffer) == [0, 1, 1, 0, 0, 0, 1, 0]
    assert len(buffer) == 8
    copied = buffer.get_bits()
    copied[0] = 1
    assert buffer.get_bits()[0] == 0
    assert buffer.extract_string() == "b"


@pytest.mark.parametrize("value", [-1, 2, "1", None])
def test_invalid_bits_are_rejected(value):
    with pytest.raises(ValueError, match="integer 0 or 1"):
        BitBuffer().append_bit(value)


def test_incomplete_byte_can_be_rejected_or_padded_without_mutation():
    buffer = BitBuffer()
    buffer.append_bits([0, 1, 0, 0, 0, 0, 0])
    with pytest.raises(ValueError, match="whole number"):
        buffer.extract_bytes()
    assert buffer.extract_bytes(pad=True) == b"@"
    assert len(buffer) == 7


def test_null_terminated_compatibility_and_decode_errors():
    assert BitBuffer(b"Secret\x00ignored").extract_string() == "Secret"
    with pytest.raises(UnicodeDecodeError):
        BitBuffer(b"\xff").extract_string(stop_at_null=False)
    assert (
        BitBuffer(b"\xff").extract_string(stop_at_null=False, errors="replace") == "�"
    )


def test_invalid_constructor_type_is_rejected():
    with pytest.raises(TypeError, match="text or bytes"):
        BitBuffer(123)
