"""Small headless tests for presentation helpers."""

from gui.app import format_bytes


def test_format_bytes():
    assert format_bytes(12) == "12 B"
    assert format_bytes(1536) == "1.5 KB"
    assert format_bytes(2 * 1024**2) == "2.0 MB"
