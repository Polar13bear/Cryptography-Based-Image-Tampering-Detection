"""
app.py — Flask Web Application & Routes
========================================
Purpose : REST API endpoints, DB helpers, 3-layer lookup,
          request handling, response formatting.

"""

import os, json, datetime, secrets, logging
from flask import Flask, render_template, request, jsonify, send_from_directory
from werkzeug.utils import secure_filename
from PIL import Image

# ── Import group modules ──────────────────────────────────────
from blockchain import Blockchain
from crypto     import (get_rsa_keys, sha256_file,
                         aes_encrypt, aes_decrypt,
                         rsa_sign, rsa_verify)
from watermark  import (generate_watermark, embed_watermark,
                         extract_watermark, localize,
                         draw_tamper_regions)

# ── Logging ───────────────────────────────────────────────────
logging.basicConfig(level=logging.INFO,
    format='%(asctime)s [%(levelname)s] %(message)s')
log = logging.getLogger(__name__)

# ── Flask app ─────────────────────────────────────────────────
app = Flask(__name__)
app.config['UPLOAD_FOLDER']      = 'uploads'
app.config['MAX_CONTENT_LENGTH'] = 16 * 1024 * 1024   # 16 MB

# ── Constants ─────────────────────────────────────────────────
DB_FILE  = 'hash_db.json'
KEYS_DIR = 'keys'
ALLOWED  = {'png', 'jpg', 'jpeg', 'bmp', 'webp'}

# ── Blockchain instance ───────────────────────────────────────
blockchain = Blockchain()


# ══════════════════════════════════════════════════════════════
# DATABASE HELPERS
# ══════════════════════════════════════════════════════════════

def load_db():
    if not os.path.exists(DB_FILE):
        return {}
    with open(DB_FILE) as f:
        return json.load(f)

def save_db(db):
    with open(DB_FILE, 'w') as f:
        json.dump(db, f, indent=2)

def allowed(fname):
    return '.' in fname and fname.rsplit('.', 1)[1].lower() in ALLOWED


# ══════════════════════════════════════════════════════════════
# 3-LAYER LOOKUP HELPER
# ══════════════════════════════════════════════════════════════

def find_record(fname, verify_p, db):
    """
    Find registry record using three methods in order:

    Layer 1 — Filename      : fast path, normal use
    Layer 2 — Watermark     : rename-proof, extracts LSB secret
    Layer 3 — Original hash : matches renamed unchanged originals

    Returns (record, method_used) or (None, None).
    """

    # Layer 1: filename
    record = db.get(fname)
    if record:
        return record, 'filename'

    # Layer 2: watermark extraction
    try:
        wm = extract_watermark(verify_p)
        if wm:
            for fn, rec in db.items():
                if rec.get('wm_secret') == wm:
                    log.info(f"Found by watermark: '{fname}' → '{fn}'")
                    return rec, 'watermark'
    except Exception as e:
        log.warning(f"Watermark fallback failed: {e}")

    # Layer 3: original hash (pre-watermark)
    try:
        submitted_hash = sha256_file(verify_p)
        for fn, rec in db.items():
            if rec.get('orig_hash') == submitted_hash:
                log.info(f"Found by original hash: '{fname}' → '{fn}'")
                return rec, 'orig_hash'
    except Exception as e:
        log.warning(f"Original hash fallback failed: {e}")

    return None, None


# ══════════════════════════════════════════════════════════════
# ROUTES
# ══════════════════════════════════════════════════════════════

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/uploads/<path:filename>')
def serve_upload(filename):
    return send_from_directory(app.config['UPLOAD_FOLDER'], filename)


# ── REGISTER ──────────────────────────────────────────────────
@app.route('/api/register', methods=['POST'])
def register():
    """
    Registration pipeline — Steps 1 to 6.

    Step 1  : Save original image
    Step 1b : Validate image dimensions (image bomb protection)
    Step 2  : Embed unique LSB watermark (R+G+B channels)
    Step 3  : SHA-256 of watermarked image
    Step 4  : AES-256 encrypt hash for DB
    Step 5  : RSA-2048 sign raw hash
    Step 6  : Store in DB + mine blockchain block
    """
    if 'image' not in request.files:
        return jsonify({'error': 'No image provided'}), 400
    f = request.files['image']
    if not f or not allowed(f.filename):
        return jsonify({'error': 'Invalid file type. Allowed: png jpg jpeg bmp webp'}), 400

    fname  = secure_filename(f.filename)
    orig_p = os.path.join(app.config['UPLOAD_FOLDER'], 'orig_' + fname)
    wm_p   = os.path.join(app.config['UPLOAD_FOLDER'], 'wm_'   + fname)

    # STEP 1 — save original image
    f.save(orig_p)
    log.info(f"Registering: {fname}")

    # STEP 1b — validate image dimensions (prevent image bomb attacks)
    try:
        with Image.open(orig_p) as pil_img:
            w, h = pil_img.size
            if w * h > 100_000_000:   # 100 megapixel limit
                os.remove(orig_p)
                return jsonify({'error': 'Image too large. Max 100 megapixels.'}), 400
    except Exception as e:
        os.remove(orig_p)
        return jsonify({'error': f'Cannot read image: {e}'}), 400

    # STEP 2 — embed unique LSB watermark across R+G+B channels
    wm_secret = generate_watermark(fname)
    try:
        embed_watermark(orig_p, wm_p, wm_secret)
    except ValueError as e:
        os.remove(orig_p)
        return jsonify({'error': f'Image too small to embed watermark: {e}'}), 400

    # STEP 3b — hash of ORIGINAL image (for identity lookup)
    orig_hash = sha256_file(orig_p)

    # STEP 3 — SHA-256 of the watermarked image
    raw_hash = sha256_file(wm_p)

    # STEP 4 — AES-256 encrypt hash for DB storage
    enc_hash = aes_encrypt(raw_hash)

    # STEP 5 — RSA-2048 sign the RAW hash (standard PKI)
    priv, pub = get_rsa_keys()
    signature = rsa_sign(raw_hash, priv)

    # STEP 6 — store in DB + mine block onto blockchain
    db = load_db()
    db[fname] = {
        'enc_hash':   enc_hash,      # AES-encrypted SHA-256
        'signature':  signature,     # RSA sig of raw hash
        'wm_secret':  wm_secret,     # unique per-image watermark
        'orig_hash':  orig_hash,     # hash of original (pre-watermark)
        'orig_file':  'orig_' + fname,
        'wm_file':    'wm_'   + fname,
        'registered': datetime.datetime.now().isoformat(),
    }
    save_db(db)

    block = blockchain.add_block(fname, raw_hash, signature)
    valid, vmsg = blockchain.is_valid()
    log.info(f"Registered {fname} — block #{block.index}, chain_valid={valid}")

    return jsonify({
        'success':     True,
        'filename':    fname,
        'raw_hash':    raw_hash,
        'enc_hash':    enc_hash[:48] + '…',
        'signature':   signature[:48] + '…',
        'watermark':   wm_secret,
        'wm_url':      f'/uploads/wm_{fname}',
        'registered':  db[fname]['registered'],
        'blockchain': {
            'block_index':  block.index,
            'block_hash':   block.hash,
            'prev_hash':    block.previous_hash,
            'proof':        block.proof,
            'chain_length': len(blockchain.chain),
            'chain_valid':  valid,
        }
    })


# ── VERIFY ────────────────────────────────────────────────────
@app.route('/api/verify', methods=['POST'])
def verify():
    """
    Verification pipeline — Steps 7 to 12.

    Step 7  : Extract watermark and compare
    Step 8  : Generate new SHA-256 hash
    Step 9a : AES decrypt stored hash
    Step 9b : Cross-validate with blockchain
    Step 10 : RSA signature verification
    Step 11 : Compare new hash vs stored hash
    Step 12 : Final verdict — AUTHENTIC or TAMPERED
    """
    if 'image' not in request.files:
        return jsonify({'error': 'No image provided'}), 400
    f = request.files['image']
    if not f or not allowed(f.filename):
        return jsonify({'error': 'Invalid file type'}), 400

    fname    = secure_filename(f.filename)
    verify_p = os.path.join(app.config['UPLOAD_FOLDER'], 'verify_' + fname)
    f.save(verify_p)

    db = load_db()

    # 3-layer lookup
    record, lookup_method = find_record(fname, verify_p, db)
    if not record:
        if os.path.exists(verify_p):
            os.remove(verify_p)
        return jsonify({
            'success': False, 'status': 'unregistered',
            'message': 'Image not found in registry. Register it first.',
        })

    # Resolve original registered filename for blockchain lookup
    orig_fname = next(
        (fn for fn, rec in db.items() if rec is record),
        fname
    )

    failures = []
    steps    = {}

    # STEP 7 — extract watermark
    try:
        extracted_wm = extract_watermark(verify_p)
    except Exception as e:
        extracted_wm = ''
        log.warning(f"Watermark extraction error: {e}")

    wm_ok = extracted_wm.strip() == record['wm_secret'].strip()
    steps.update({
        'watermark_extracted': extracted_wm,
        'watermark_expected':  record['wm_secret'],
        'watermark_ok':        wm_ok,
    })
    if not wm_ok:
        failures.append({
            'step':   'Step 7 — Watermark',
            'detail': f'Expected "{record["wm_secret"]}" | Got "{extracted_wm}"'
        })

    # STEP 8 — new SHA-256
    new_hash = sha256_file(verify_p)
    steps['new_hash'] = new_hash

    # STEP 9a — AES decrypt stored hash
    try:
        stored_hash = aes_decrypt(record['enc_hash'])
        decrypt_ok  = True
    except Exception as e:
        stored_hash = ''
        decrypt_ok  = False
        failures.append({'step': 'Step 9 — AES Decrypt', 'detail': str(e)})
    steps['stored_hash'] = stored_hash

    # STEP 9b — blockchain cross-validation
    bc_block    = blockchain.find(orig_fname)
    chain_valid, chain_msg = blockchain.is_valid()
    bc_ok = (
        bc_block is not None
        and bc_block.sha256_hash == stored_hash
        and bc_block.signature   == record['signature']
        and chain_valid
    )
    steps['blockchain_ok'] = bc_ok
    if not bc_ok:
        detail = 'No block found' if not bc_block else (
                 'Chain tampered' if not chain_valid else
                 'Block data mismatch with DB')
        failures.append({'step': 'Step 9b — Blockchain', 'detail': detail})

    # STEP 10 — RSA verify
    _, pub = get_rsa_keys()
    sig_ok = rsa_verify(stored_hash, record['signature'], pub)
    steps['signature_valid'] = sig_ok
    if not sig_ok:
        failures.append({'step': 'Step 10 — RSA Signature', 'detail': 'Invalid'})

    # STEP 11 — compare hashes
    hash_ok = decrypt_ok and (new_hash == stored_hash)
    steps['hash_match'] = hash_ok
    if not hash_ok:
        failures.append({
            'step':   'Step 11 — Hash Mismatch',
            'detail': f'Stored {stored_hash[:24]}… ≠ Current {new_hash[:24]}…'
        })

    # STEP 12 — final verdict
    authentic = wm_ok and sig_ok and hash_ok and bc_ok
    steps['authentic'] = authentic

    bc_info = {
        'block_index':  bc_block.index  if bc_block else None,
        'block_hash':   bc_block.hash   if bc_block else None,
        'block_found':  bc_block is not None,
        'chain_valid':  chain_valid,
        'chain_msg':    chain_msg,
        'chain_length': len(blockchain.chain),
    }

    log.info(f"Verify {fname}: {'AUTHENTIC' if authentic else 'TAMPERED'} "
             f"(found by {lookup_method})")

    if authentic:
        if os.path.exists(verify_p):
            os.remove(verify_p)
        return jsonify({
            'success':           True,
            'status':            'authentic',
            'message':           'AUTHENTIC — all 4 checks passed.',
            'lookup_method':     lookup_method,
            'original_filename': orig_fname,
            'steps':             steps,
            'blockchain':        bc_info,
            'registered':        record['registered'],
        })

    # tamper localization
    wm_path  = os.path.join(app.config['UPLOAD_FOLDER'], record['wm_file'])
    boxes, dims = [], (0, 0)
    diff_url = None
    if os.path.exists(wm_path):
        boxes, dims = localize(wm_path, verify_p)
        if boxes:
            diff_p = os.path.join(app.config['UPLOAD_FOLDER'], 'diff_' + fname)
            draw_tamper_regions(verify_p, boxes, diff_p)
            diff_url = f'/uploads/diff_{fname}'

    if os.path.exists(verify_p):
        os.remove(verify_p)

    return jsonify({
        'success':           False,
        'status':            'tampered',
        'message':           'TAMPERED — one or more checks failed.',
        'lookup_method':     lookup_method,
        'original_filename': orig_fname,
        'failures':          failures,
        'steps':             steps,
        'blockchain':        bc_info,
        'tampered_regions':  boxes,
        'image_dims':        {'w': dims[0], 'h': dims[1]},
        'diff_url':          diff_url,
        'registered':        record['registered'],
    })


# ── BLOCKCHAIN EXPLORER ───────────────────────────────────────
@app.route('/api/blockchain')
def get_chain():
    valid, msg = blockchain.is_valid()
    return jsonify({
        'chain':      blockchain.all_blocks(),
        'length':     len(blockchain.chain),
        'is_valid':   valid,
        'message':    msg,
        'difficulty': blockchain.DIFFICULTY,
    })


# ── REGISTRY ──────────────────────────────────────────────────
@app.route('/api/registry')
def get_registry():
    db = load_db()
    entries = sorted([
        {
            'filename':   fn,
            'registered': r['registered'],
            'wm_file':    r.get('wm_file', ''),
            'watermark':  r.get('wm_secret', ''),
        }
        for fn, r in db.items()
    ], key=lambda x: x['registered'], reverse=True)
    return jsonify({'entries': entries, 'count': len(entries)})


@app.route('/api/registry/<filename>', methods=['DELETE'])
def delete_entry(filename):
    db = load_db()
    if filename not in db:
        return jsonify({'error': 'Not found'}), 404
    rec = db.pop(filename)
    save_db(db)
    # remove all associated files
    for key in ('orig_file', 'wm_file'):
        fp = os.path.join(app.config['UPLOAD_FOLDER'], rec.get(key, ''))
        if fp and os.path.exists(fp):
            os.remove(fp)
    diff_p = os.path.join(app.config['UPLOAD_FOLDER'], 'diff_' + filename)
    if os.path.exists(diff_p):
        os.remove(diff_p)
    log.info(f"Deleted registry entry: {filename}")
    return jsonify({'success': True})


# ── HEALTH ────────────────────────────────────────────────────
@app.route('/api/health')
def health():
    valid, msg = blockchain.is_valid()
    return jsonify({
        'status':       'ok',
        'db_entries':   len(load_db()),
        'chain_blocks': len(blockchain.chain),
        'chain_valid':  valid,
        'chain_msg':    msg,
    })


# ── ENTRY POINT ───────────────────────────────────────────────
if __name__ == '__main__':
    os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)
    os.makedirs(KEYS_DIR, exist_ok=True)
    log.info("Starting ImageGuard — Tampered Image Detection System")
    app.run(debug=False, host='0.0.0.0', port=5000)