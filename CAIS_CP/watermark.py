"""
watermark.py — LSB Steganographic Watermarking & Tamper Localization
=====================================================================
Purpose : Embed and extract an invisible watermark using LSB
          steganography across R, G, B channels.
          Also handles tamper localization via OpenCV pixel-diff.

Steps covered:
  Step 2  — Watermark embedding (registration)
  Step 7  — Watermark extraction (verification)
  Bonus   — Tamper localization (highlight modified regions)
"""

import os, secrets, logging
import cv2
import numpy as np
from PIL import Image

log = logging.getLogger(__name__)

WM_END_MARKER = '1111111111111111'   # 16 ones = end-of-watermark sentinel


# ══════════════════════════════════════════════════════════════
# IMAGE LOADING HELPER
# ══════════════════════════════════════════════════════════════

def _load_image(path):
    """
    Load image using OpenCV. Falls back to PIL if OpenCV fails
    (e.g. for some WEBP or unusual format files).
    Returns BGR numpy array.
    """
    img = cv2.imread(path)
    if img is None:
        pil = Image.open(path).convert('RGB')
        img = np.array(pil)[:, :, ::-1].copy()
    return img


# ══════════════════════════════════════════════════════════════
# WATERMARK GENERATION
# ══════════════════════════════════════════════════════════════

def generate_watermark(filename):
    """
    Generate a unique watermark secret for each image.
    Format: WM-<FILENAME_PREFIX>-<16-char random hex>
    Example: WM-PHOTO-3A9F2B1C8D4E7F6A

    Using a random token ensures no two registrations share
    the same watermark even for identically named files.
    """
    token = secrets.token_hex(8).upper()
    base  = os.path.splitext(filename)[0].upper()[:10]
    return f"WM-{base}-{token}"


# ══════════════════════════════════════════════════════════════
# STEP 2 — WATERMARK EMBEDDING (LSB Steganography)
# ══════════════════════════════════════════════════════════════

def embed_watermark(src_path, dst_path, secret):
    """
    Embed a secret string invisibly into an image using LSB steganography.

    How it works:
    - Convert secret to binary (8 bits per character)
    - Append 16-bit end marker (all ones)
    - Modify the Least Significant Bit of each pixel channel (R, G, B)
      in order across the flattened image

    Why R+G+B (not just blue):
    - 3 bits per pixel instead of 1 → 3× capacity
    - More resilient to single-channel modifications
    - A ±1 change in pixel value (1/255) is invisible to human eye

    Raises ValueError if image is too small to hold the secret.
    """
    img  = _load_image(src_path)
    h, w = img.shape[:2]

    binary = ''.join(format(ord(c), '08b') for c in secret) + WM_END_MARKER
    cap    = h * w * 3   # total available bits (3 channels × pixels)

    if len(binary) > cap:
        raise ValueError(
            f"Image too small to embed watermark: "
            f"need {len(binary)} bits, have {cap}"
        )

    flat = img.flatten().astype(np.int32)
    for i, bit in enumerate(binary):
        flat[i] = (flat[i] & 0xFE) | int(bit)   # clear LSB, set new bit

    img = flat.reshape(h, w, 3).astype(np.uint8)
    cv2.imwrite(dst_path, img)
    log.info(f"Watermark embedded: '{secret}' → {dst_path}")


# ══════════════════════════════════════════════════════════════
# STEP 7 — WATERMARK EXTRACTION (LSB Steganography)
# ══════════════════════════════════════════════════════════════

def extract_watermark(src_path):
    """
    Extract the hidden watermark secret from an image.

    How it works:
    - Read the LSB of each pixel channel (R, G, B) in order
    - Group bits into 8-bit bytes → ASCII characters
    - Stop when the 16-bit end marker (all ones) is found
    - Return the reconstructed string

    Returns empty string if no valid watermark is found.
    """
    img  = _load_image(src_path)
    flat = img.flatten()
    bits = ''.join(str(int(p) & 1) for p in flat)

    chars = []
    for i in range(0, len(bits) - 8, 8):
        byte      = bits[i:i+8]
        next_byte = bits[i+8:i+16] if i + 16 <= len(bits) else ''
        # End marker = 16 consecutive ones = two bytes of 0xFF
        if byte == '11111111' and next_byte == '11111111':
            break
        chars.append(chr(int(byte, 2)))

    return ''.join(chars)


# ══════════════════════════════════════════════════════════════
# BONUS — TAMPER LOCALIZATION
# ══════════════════════════════════════════════════════════════

def localize(orig_path, test_path):
    """
    Identify and return bounding boxes of tampered regions.

    How it works:
    1. Convert both images to grayscale
    2. Compute absolute pixel difference
    3. Threshold at intensity 25 to find changed pixels
    4. Dilate to group nearby changed pixels into regions
    5. Find contours and compute bounding rectangles
    6. Filter out tiny noise (area < 50 pixels)

    Returns:
        boxes — list of {'x','y','w','h'} dicts
        dims  — (width, height) of original image
    """
    orig = _load_image(orig_path)
    test = _load_image(test_path)

    if orig.shape != test.shape:
        test = cv2.resize(test, (orig.shape[1], orig.shape[0]))

    diff    = cv2.absdiff(cv2.cvtColor(orig, cv2.COLOR_BGR2GRAY),
                          cv2.cvtColor(test, cv2.COLOR_BGR2GRAY))
    _, thr  = cv2.threshold(diff, 25, 255, cv2.THRESH_BINARY)
    kernel  = np.ones((5, 5), np.uint8)
    thr     = cv2.dilate(thr, kernel, iterations=2)
    cnts, _ = cv2.findContours(thr, cv2.RETR_EXTERNAL,
                                cv2.CHAIN_APPROX_SIMPLE)
    boxes = [
        {'x': int(x), 'y': int(y), 'w': int(w), 'h': int(h)}
        for c in cnts
        for x, y, w, h in [cv2.boundingRect(c)]
        if cv2.contourArea(c) > 50
    ]
    return boxes, (orig.shape[1], orig.shape[0])


def draw_tamper_regions(image_path, boxes, output_path):
    """
    Draw red bounding boxes over tampered regions and save diff image.
    Called when tamper localization finds modified areas.
    """
    img = _load_image(image_path).copy()
    for b in boxes:
        cv2.rectangle(img,
                      (b['x'], b['y']),
                      (b['x']+b['w'], b['y']+b['h']),
                      (0, 0, 255), 3)
        cv2.putText(img, 'TAMPERED',
                    (b['x'], max(b['y']-8, 16)),
                    cv2.FONT_HERSHEY_SIMPLEX, 0.65, (0, 0, 255), 2)
    cv2.imwrite(output_path, img)