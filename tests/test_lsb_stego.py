import pytest
import os
from PIL import Image
from core.lsb_stego import LSBSteganography

@pytest.fixture
def test_image_paths(tmp_path):
    # Setup
    input_img = str(tmp_path / "test_input.png")
    output_img = str(tmp_path / "test_output.png")
    
    # Create a simple red 100x100 image to use as our carrier
    img = Image.new('RGB', (100, 100), color=(255, 0, 0))
    img.save(input_img)
    
    yield input_img, output_img
    
    # Teardown
    if os.path.exists(input_img):
        os.remove(input_img)
    if os.path.exists(output_img):
        os.remove(output_img)

def test_encode_decode_success(test_image_paths):
    input_img, output_img = test_image_paths
    secret = "This is a strictly confidential test message!"
    
    # Encode
    success = LSBSteganography.encode(input_img, secret, output_img)
    assert success is True
    assert os.path.exists(output_img)
    
    # Decode
    extracted = LSBSteganography.decode(output_img)
    assert extracted == secret

def test_message_too_large(test_image_paths):
    input_img, output_img = test_image_paths
    
    # 100x100 image has 10,000 pixels. 3 channels each = 30,000 bits
    # Max bytes = 30,000 / 8 = 3750 bytes
    large_message = "A" * 4000
    
    with pytest.raises(ValueError, match="Message is too large to hide"):
        LSBSteganography.encode(input_img, large_message, output_img)

def test_file_not_found():
    with pytest.raises(FileNotFoundError):
        LSBSteganography.encode("non_existent.png", "Secret", "out.png")
        
    with pytest.raises(FileNotFoundError):
        LSBSteganography.decode("non_existent.png")

def test_encode_empty_message(test_image_paths):
    input_img, output_img = test_image_paths
    
    # It should still encode the null terminator even if string is empty
    LSBSteganography.encode(input_img, "", output_img)
    extracted = LSBSteganography.decode(output_img)
    
    assert extracted == ""
