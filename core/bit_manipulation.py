class BitBuffer:
    """
    A custom data structure to manage string to bit, and bit to string conversions
    to satisfy the coursework requirement of using user-defined data structures
    instead of just using native Python types for core logic.
    """
    
    def __init__(self, data: str = ""):
        self.data_string = data
        self.bits = self._string_to_bits(data) if data else []

    def _string_to_bits(self, text: str) -> list[int]:
        """Convert a string directly into a list of integers (0 or 1)."""
        bits = []
        for char in text:
            # Get the ASCII value 
            ascii_val = ord(char)
            # Convert to 8-bit binary representation and extract each bit
            for i in range(7, -1, -1):
                bit = (ascii_val >> i) & 1
                bits.append(bit)
        return bits

    def append_bit(self, bit: int):
        """Append a single bit (used during decoding)."""
        if bit not in (0, 1):
            raise ValueError("Only 0 or 1 can be appended.")
        self.bits.append(bit)

    def get_bits(self) -> list[int]:
        """Return the array of bits."""
        return self.bits

    def extract_string(self) -> str:
        """Convert the stored bits back into a readable string."""
        if len(self.bits) % 8 != 0:
            # We pad with 0s if it's not a complete byte (though ideally it always is)
            padding = 8 - (len(self.bits) % 8)
            self.bits.extend([0] * padding)

        chars = []
        for i in range(0, len(self.bits), 8):
            byte = self.bits[i:i+8]
            # Convert byte (list of 8 bits) to an integer
            char_val = 0
            for bit in byte:
                char_val = (char_val << 1) | bit
            
            # Stop if we hit a null terminator (optional, but good practice for LSB)
            if char_val == 0:
                break
                
            chars.append(chr(char_val))
            
        self.data_string = "".join(chars)
        return self.data_string

    def __len__(self) -> int:
        """Return the total number of bits currently stored."""
        return len(self.bits)
