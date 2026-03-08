import pytest
from core.bit_manipulation import BitBuffer

def test_string_to_bits_conversion():
    buffer = BitBuffer("A")
    # 'A' is ascii 65 = 01000001
    assert buffer.get_bits() == [0, 1, 0, 0, 0, 0, 0, 1]

def test_bits_to_string_conversion():
    buffer = BitBuffer()
    # 'B' is ascii 66 = 01000010
    bits = [0, 1, 0, 0, 0, 0, 1, 0]
    for b in bits:
        buffer.append_bit(b)
    assert buffer.extract_string() == "B"

def test_long_string_conversion():
    text = "Hello, World! 123"
    buffer = BitBuffer(text)
    # The extracted string should be exactly the same
    assert buffer.extract_string() == text

def test_append_invalid_bit():
    buffer = BitBuffer()
    with pytest.raises(ValueError):
        buffer.append_bit(2)

def test_null_termination():
    text = "Secret"
    buffer = BitBuffer(text + chr(0) + "Garbage")
    # The extract process should stop at the null character
    assert buffer.extract_string() == text

def test_length():
    buffer = BitBuffer("AB") # 2 bytes = 16 bits
    assert len(buffer) == 16
