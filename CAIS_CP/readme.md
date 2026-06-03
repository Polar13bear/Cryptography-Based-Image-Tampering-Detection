# ImageGuard — Tampered Image Detection with Hash Verification

> **CAIS Project · TY-CS-B · Group B10 · VIT Pune · 2025-26**  
> Subject: Cryptography and Information Security · Guide: Prof. Jyoti Yadav

---

## Group Members

| Roll No | PRN | Name |
|---|---|---|
| 18 | 12311889 | Vidya Gandhale |
| 17 | 12311328 | Kartik Gambhire |
| 11 | 12311572 | Aryan Dongare |
| 06 | 12311591 | Aryan Dharmadhikari |

---

## What This System Does

ImageGuard detects whether a digital image has been tampered with after it was registered. It implements **all 12 steps** of the project specification using four independent cryptographic layers:

- **SHA-256** — unique fingerprint of the watermarked image
- **AES-256-CBC** — encrypts the hash for database confidentiality
- **RSA-2048** — digitally signs the hash for authentication and non-repudiation
- **LSB Steganography (R+G+B)** — invisible watermark embedded across all 3 colour channels
- **Local PoW Blockchain** — immutable registry of all registered image hashes

---

## Setup

```bash
# 1. Install dependencies
pip install -r requirements.txt

# 2. Run the server
python app.py

# 3. Open browser
http://localhost:5000
```

All keys, databases, and upload folders are created automatically on first run.

---

## Project Structure

```
imageguard/
├── app.py                  ← Main Flask application (all 12 steps)
├── requirements.txt        ← Python dependencies
├── templates/
│   └── index.html          ← Web UI (5 tabs)
├── hash_db.json            ← Auto-created: AES-encrypted hashes + signatures
├── blockchain.json         ← Auto-created: Proof-of-Work chain
├── keys/
│   ├── private.pem         ← Auto-created: RSA-2048 private key
│   ├── public.pem          ← Auto-created: RSA-2048 public key
│   └── aes.key             ← Auto-created: AES-256 key
└── uploads/
    ├── orig_*.png          ← Original uploaded images
    ├── wm_*.png            ← Watermarked copies (use these for verification)
    └── diff_*.png          ← Tamper diff images with red bounding boxes
```

---

## The 12 Steps

### Registration Phase

| Step | Name | What Happens |
|---|---|---|
| 1 | Input Image | Original image saved |
| 2 | Watermark Embed | Unique secret embedded in R+G+B LSBs (invisible) |
| 3 | SHA-256 Hash | Hash of the watermarked image computed |
| 4 | AES Encrypt | Hash encrypted with AES-256-CBC + random IV |
| 5 | RSA Sign | Raw SHA-256 hash signed with RSA-2048 private key |
| 6 | Secure Storage | DB + blockchain block mined with Proof of Work |

### Verification Phase

| Step | Name | What Happens |
|---|---|---|
| 7 | Extract Watermark | LSBs read back and decoded → compared to stored secret |
| 8 | New SHA-256 | Fresh hash of submitted image computed |
| 9 | AES Decrypt + Blockchain | Stored hash decrypted + blockchain cross-validated |
| 10 | RSA Verify | Signature checked with RSA public key |
| 11 | Compare Hashes | New hash vs decrypted stored hash |
| 12 | Result | AUTHENTIC if all 4 checks pass, TAMPERED if any fail |

---

## How Verification Lookup Works (3 Layers)

The system finds the registered record using three methods in order:

```
Layer 1 — Filename         fast path, normal use
Layer 2 — Watermark        rename-proof fallback (extracts LSB secret)
Layer 3 — Original hash    matches renamed unchanged original images
```

This means verification works even if the file has been renamed.

---

## All Cases and Results

| Submitted Image | Filename | Result | How Found |
|---|---|---|---|
| Watermarked copy, no changes | Same | ✅ AUTHENTIC | filename |
| Watermarked copy, no changes | Renamed | ✅ AUTHENTIC | watermark |
| Watermarked copy + pixel changed | Same or renamed | 🚨 TAMPERED | watermark |
| Original (no watermark) | Same | 🚨 TAMPERED | filename |
| Original (no watermark) | Renamed | 🚨 TAMPERED | orig_hash |
| Original + changes, no watermark | Same | 🚨 TAMPERED | filename |
| Original + changes, no watermark | Renamed | ⚠️ UNREGISTERED | none |
| Completely different image | Any | ⚠️ UNREGISTERED | none |

> **Important:** Always verify the **watermarked copy** (`wm_photo.png`), not the original. The hash is computed after watermark embedding, so the watermarked copy is the officially registered version.

---

## Key Improvements Over Baseline

| Fix | Baseline | This Version |
|---|---|---|
| Watermark channels | Blue only (1 bit/pixel) | R + G + B (3 bits/pixel) |
| RSA signing target | Signs AES(hash) — non-standard | Signs raw SHA-256 — standard PKI |
| Hash storage protection | JSON file only | JSON + PoW Blockchain cross-validation |
| Rename handling | Fails — filename only | 3-layer lookup (filename → watermark → orig_hash) |
| File cleanup | Partial | All temp, diff, orig, wm files cleaned on delete |
| Image validation | None | 100 megapixel limit to prevent image bomb attacks |

---

## Known Limitations

**LSB watermark is fragile to lossy compression.** JPEG compression, WhatsApp sharing, or resizing will destroy the LSB data. Use **PNG or BMP** format for the watermarked copy. The hash check still independently catches tampering even if the watermark is destroyed.

**Local blockchain is not decentralised.** All files (`blockchain.json`, `hash_db.json`, keys) are on the same machine. A determined attacker with full filesystem access could rewrite the chain, though it requires redoing Proof of Work for every subsequent block. A true fix would use a public blockchain like Ethereum. This is documented as a future enhancement.

**Renamed + changed + no watermark = UNREGISTERED.** If all three identifiers (filename, watermark, original hash) are simultaneously destroyed, the system has no way to link the image to a registered record. This is correct behaviour — not a bug.

---

## Security Properties

| Property | Provided By |
|---|---|
| Integrity | SHA-256 — any pixel change changes the hash |
| Authentication | RSA-2048 — only key holder could have signed |
| Non-Repudiation | RSA-2048 — signer cannot deny registration |
| Confidentiality | AES-256-CBC — hash in DB is encrypted |
| Ownership Proof | LSB Watermark — unique secret per image |
| Immutability | PoW Blockchain — chain rewrite requires computation |
| Localization | OpenCV pixel-diff — highlights exact tampered regions |

---

## Technology Stack

| Library | Role |
|---|---|
| Flask | Web framework, REST API |
| hashlib | SHA-256 hash generation |
| PyCryptodome | RSA-2048 signing, AES-256-CBC encryption |
| OpenCV | LSB watermark embed/extract, tamper localization |
| Pillow | Image loading fallback, dimension validation |

---

## API Endpoints

| Method | Endpoint | Description |
|---|---|---|
| POST | `/api/register` | Register an image (runs steps 1–6) |
| POST | `/api/verify` | Verify an image (runs steps 7–12) |
| GET | `/api/registry` | List all registered images |
| DELETE | `/api/registry/<filename>` | Remove a registered image |
| GET | `/api/blockchain` | View blockchain explorer data |
| GET | `/api/health` | System health check |

---

## Viva Quick Reference

**Q: Why compute hash after watermarking?**  
A: The watermark becomes part of the fingerprint. If someone strips the watermark, the hash changes and tampering is detected.

**Q: Why AES if RSA already signs?**  
A: AES provides confidentiality of the stored hash — someone who reads `hash_db.json` cannot see the hash values. RSA provides integrity. They serve different security properties.

**Q: Why local blockchain and not Ethereum?**  
A: Local blockchain demonstrates all blockchain concepts — blocks, Proof of Work, chain linkage, immutability detection. Ethereum integration is the planned future enhancement.

**Q: What if the watermark is destroyed?**  
A: The SHA-256 hash check still independently catches any modification. Watermark = ownership proof, Hash = integrity proof. Both are independent.

**Q: What is the one undetectable case?**  
A: A registered image that is modified, renamed, and has no watermark — all three identifiers are simultaneously destroyed. The system returns UNREGISTERED. This is a known limitation of exact-match cryptography without perceptual hashing.