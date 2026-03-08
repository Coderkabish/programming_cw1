from PIL import Image
from core.bit_manipulation import BitBuffer
import os

class LSBSteganography:
    """
    Core implementation of the Least Significant Bit (LSB) image steganography algorithm.
    It reads the image pixels and modifies the lowest bit of each color channel to embed data.
    """
    @staticmethod
    def encode(image_path: str, secret_message: str, output_path: str) -> bool:
        """
        Embeds a secret message into an image file.
        Uses a custom BitBuffer structure to serialize the string into bits.
        """
        if not os.path.exists(image_path):
            raise FileNotFoundError(f"Carrier image not found: {image_path}")

        # The message will be terminated with a null byte (8 zeroes) so the decoder knows when to stop
        buffer = BitBuffer(secret_message + chr(0))
        bits_to_hide = buffer.get_bits()
        total_bits = len(bits_to_hide)
        
        try:
            image = Image.open(image_path)
            # Ensure image is in RGB mode so we have consistent 3 channels
            if image.mode != 'RGB':
                image = image.convert('RGB')
                
            pixels = list(image.getdata())
        except Exception as e:
            raise ValueError(f"Could not open/process image: {e}")

        # Check if the image is large enough to hold the message
        # Each pixel has 3 RGB values, so we can hide 3 bits per pixel
        max_bytes = (len(pixels) * 3) // 8
        if len(secret_message) > max_bytes:
            raise ValueError(f"Message is too large to hide in this image. Max bytes: {max_bytes}")

        new_pixels = []
        bit_idx = 0

        for pixel in pixels:
            # Note: pixels are represented as an (R, G, B) tuple
            # If we've hidden all bits, just keep the remaining pixels unchanged
            if bit_idx >= total_bits:
                new_pixels.append(pixel)
                continue

            # Convert tuple to list to allow modification
            color_channels = list(pixel)
            
            for i in range(3): # For R, G, B
                if bit_idx < total_bits:
                    # Clear the least significant bit and insert our message bit
                    # bitwise AND with ~1 (which is 254) clears the LSB
                    # bitwise OR with the message bit sets the LSB
                    color_channels[i] = (color_channels[i] & ~1) | bits_to_hide[bit_idx]
                    bit_idx += 1
            
            new_pixels.append(tuple(color_channels))

        # Create new image with modified pixels
        encoded_image = Image.new('RGB', image.size)
        encoded_image.putdata(new_pixels)
        encoded_image.save(output_path)
        
        return True

    @staticmethod
    def decode(image_path: str) -> str:
        """
        Extracts a hidden secret message from an image file.
        Reads the lowest bit of each pixel channel and appends it to a BitBuffer.
        """
        if not os.path.exists(image_path):
            raise FileNotFoundError(f"Stego image not found: {image_path}")
            
        try:
             image = Image.open(image_path)
             if image.mode != 'RGB':
                image = image.convert('RGB')
             pixels = list(image.getdata())
        except Exception as e:
             raise ValueError(f"Could not open/process image: {e}")

        buffer = BitBuffer("")
        
        for pixel in pixels:
            for channel_value in pixel:
                # Extract the least significant bit (value & 1)
                extracted_bit = channel_value & 1
                buffer.append_bit(extracted_bit)
                
                # We check for the null terminator (8 chronological zeros) in extract_string
                # Optimization: if we just appended a full byte, check if it was 0
                if len(buffer) % 8 == 0:
                    bits = buffer.get_bits()[-8:]
                    if sum(bits) == 0: 
                        # We hit the null character (8 zeros). We can stop extracting early
                        # Remove the null character bits before returning string
                        buffer.bits = buffer.bits[:-8]
                        return buffer.extract_string()

        # If no null terminator was found, try extracting what we have
        return buffer.extract_string()
