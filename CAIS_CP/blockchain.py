"""
blockchain.py — Local Proof-of-Work Blockchain
===============================================
Purpose : Immutable hash registry using PoW blockchain.
          Each registered image gets a mined block.
          Chain is validated on every verification.
"""

import hashlib, json, datetime, os, logging

log = logging.getLogger(__name__)

BLOCKCHAIN_FILE = 'blockchain.json'


class Block:
    """Single block in the chain."""

    def __init__(self, index, timestamp, filename,
                 sha256_hash, signature, previous_hash, proof):
        self.index         = index
        self.timestamp     = timestamp
        self.filename      = filename
        self.sha256_hash   = sha256_hash    # raw SHA-256 of watermarked image
        self.signature     = signature      # RSA signature of hash
        self.previous_hash = previous_hash
        self.proof         = proof
        self.hash          = self._compute_hash()

    def _compute_hash(self):
        """Compute this block's hash from all its fields."""
        s = json.dumps({
            'index':         self.index,
            'timestamp':     self.timestamp,
            'filename':      self.filename,
            'sha256_hash':   self.sha256_hash,
            'signature':     self.signature,
            'previous_hash': self.previous_hash,
            'proof':         self.proof,
        }, sort_keys=True)
        return hashlib.sha256(s.encode()).hexdigest()

    def to_dict(self):
        return {
            'index':         self.index,
            'timestamp':     self.timestamp,
            'filename':      self.filename,
            'sha256_hash':   self.sha256_hash,
            'signature':     self.signature,
            'previous_hash': self.previous_hash,
            'proof':         self.proof,
            'hash':          self.hash,
        }


class Blockchain:
    """
    Local Proof-of-Work blockchain.
    Difficulty = 3 means every block hash must start with '000'.
    """

    DIFFICULTY = 3

    def __init__(self):
        self.chain = []
        self._load_or_create()

    # ── Persistence ───────────────────────────────────────────

    def _load_or_create(self):
        if os.path.exists(BLOCKCHAIN_FILE):
            with open(BLOCKCHAIN_FILE) as f:
                raw = json.load(f)
            self.chain = [self._from_dict(b) for b in raw]
            log.info(f"Loaded blockchain: {len(self.chain)} blocks")
        else:
            self._genesis()

    def _save(self):
        with open(BLOCKCHAIN_FILE, 'w') as f:
            json.dump([b.to_dict() for b in self.chain], f, indent=2)

    def _from_dict(self, d):
        b = Block(d['index'], d['timestamp'], d['filename'],
                  d['sha256_hash'], d['signature'],
                  d['previous_hash'], d['proof'])
        b.hash = d['hash']
        return b

    # ── Genesis ───────────────────────────────────────────────

    def _genesis(self):
        g = Block(0, datetime.datetime.utcnow().isoformat(),
                  'GENESIS', '0'*64, '0'*64, '0'*64, 0)
        self.chain.append(g)
        self._save()
        log.info("Genesis block created")

    # ── Proof of Work ─────────────────────────────────────────

    def _mine(self, index, timestamp, filename,
              sha256_hash, signature, prev_hash):
        """Find proof value so block hash starts with DIFFICULTY zeros."""
        prefix = '0' * self.DIFFICULTY
        proof  = 0
        while True:
            candidate = json.dumps({
                'index': index, 'timestamp': timestamp,
                'filename': filename, 'sha256_hash': sha256_hash,
                'signature': signature, 'previous_hash': prev_hash,
                'proof': proof,
            }, sort_keys=True)
            if hashlib.sha256(candidate.encode()).hexdigest().startswith(prefix):
                return proof
            proof += 1

    # ── Add Block (Step 6) ────────────────────────────────────

    def add_block(self, filename, sha256_hash, signature):
        """Mine a new block and append it to the chain."""
        last      = self.chain[-1]
        index     = last.index + 1
        ts        = datetime.datetime.utcnow().isoformat()
        prev_hash = last.hash
        proof     = self._mine(index, ts, filename,
                               sha256_hash, signature, prev_hash)
        block     = Block(index, ts, filename,
                          sha256_hash, signature, prev_hash, proof)
        self.chain.append(block)
        self._save()
        log.info(f"Block #{index} mined — proof={proof}")
        return block

    # ── Validate Chain (Step 9b) ──────────────────────────────

    def is_valid(self):
        """
        Validate the entire chain:
        - Each block's hash matches its recomputed hash
        - Each block links correctly to the previous block's hash
        - Each block satisfies Proof of Work
        """
        prefix = '0' * self.DIFFICULTY
        for i in range(1, len(self.chain)):
            cur  = self.chain[i]
            prev = self.chain[i - 1]
            if cur.hash != cur._compute_hash():
                return False, f"Block {i}: hash tampered"
            if cur.previous_hash != prev.hash:
                return False, f"Block {i}: broken chain link"
            if not cur.hash.startswith(prefix):
                return False, f"Block {i}: invalid proof of work"
        return True, "Chain is intact"

    # ── Find Block ────────────────────────────────────────────

    def find(self, filename):
        """Return the latest block registered under this filename."""
        result = None
        for b in self.chain:
            if b.filename == filename:
                result = b
        return result

    def all_blocks(self):
        return [b.to_dict() for b in self.chain]