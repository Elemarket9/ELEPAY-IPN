"""Signed Merkle checkpoints over the ledger hash chain.

Each checkpoint covers the chain entries sealed since the previous one, using the RFC 6962
/ RFC 9162 Merkle tree (leaf = SHA-256(0x00 || entry_hash), node = SHA-256(0x01 || L || R)).
Checkpoints are themselves hash-chained and signed with the switch's hybrid ML-DSA/ECDSA
key. Exported checkpoints are meant to be anchored OUTSIDE the cluster (WORM storage,
regulator feed): then even a database superuser cannot cut off recent history unnoticed,
which the hash chain alone cannot detect (SPEC_REVIEW R4).

Inclusion proofs let the switch prove to one participant that a posting is in the ledger
without revealing other participants' postings.
"""
from __future__ import annotations

import hashlib
import json
from typing import Optional

from psycopg.rows import dict_row

from packages.elepay_crypto import HybridJwsVerifier, Signer

from .hashing import GENESIS_HASH

CHECKPOINT_LOCK_KEY = 0x1E9A0002
SWITCH_ID = "ELEPAY-IPN"


def _leaf(entry_hash_hex: str) -> bytes:
    return hashlib.sha256(b"\x00" + bytes.fromhex(entry_hash_hex)).digest()


def _node(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + left + right).digest()


def _split(n: int) -> int:
    """Largest power of two strictly less than n (n >= 2)."""
    k = 1
    while k * 2 < n:
        k *= 2
    return k


def merkle_root(leaves: list[bytes]) -> bytes:
    if not leaves:
        return hashlib.sha256(b"").digest()
    if len(leaves) == 1:
        return leaves[0]
    k = _split(len(leaves))
    return _node(merkle_root(leaves[:k]), merkle_root(leaves[k:]))


def inclusion_proof(index: int, leaves: list[bytes]) -> list[bytes]:
    n = len(leaves)
    if not 0 <= index < n:
        raise IndexError(index)
    if n == 1:
        return []
    k = _split(n)
    if index < k:
        return inclusion_proof(index, leaves[:k]) + [merkle_root(leaves[k:])]
    return inclusion_proof(index - k, leaves[k:]) + [merkle_root(leaves[:k])]


def verify_inclusion(index: int, size: int, leaf: bytes, proof: list[bytes], root: bytes) -> bool:
    """RFC 9162 §2.1.3.2 verification."""
    if not 0 <= index < size:
        return False
    fn, sn, r = index, size - 1, leaf
    for p in proof:
        if sn == 0:
            return False
        if fn & 1 or fn == sn:
            r = _node(p, r)
            if not fn & 1:
                while fn & 1 == 0 and fn != 0:
                    fn >>= 1
                    sn >>= 1
        else:
            r = _node(r, p)
        fn >>= 1
        sn >>= 1
    return sn == 0 and r == root


def _body(cp: dict) -> bytes:
    keys = ("checkpoint_seq", "first_chain_seq", "last_chain_seq", "head_entry_hash", "merkle_root",
            "prev_checkpoint_hash")
    return json.dumps({"switch": SWITCH_ID, **{k: cp[k] for k in keys}}, separators=(",", ":"),
                      sort_keys=True).encode()


class Checkpointer:
    def __init__(self, pool, signer: Signer):
        self._pool = pool
        self._signer = signer

    def create(self) -> Optional[dict]:
        """Checkpoint everything sealed since the last checkpoint. None if nothing new."""
        with self._pool.connection() as conn, conn.transaction(), conn.cursor(row_factory=dict_row) as cur:
            cur.execute("SELECT pg_advisory_xact_lock(%s)", (CHECKPOINT_LOCK_KEY,))
            cur.execute("SELECT * FROM ledger_checkpoints ORDER BY checkpoint_seq DESC LIMIT 1")
            last = cur.fetchone()
            first = (last["last_chain_seq"] + 1) if last else 1
            cur.execute("SELECT chain_seq, entry_hash FROM ledger_chain WHERE chain_seq >= %s ORDER BY chain_seq",
                        (first,))
            rows = cur.fetchall()
            if not rows:
                return None
            # Only contiguous ranges: a gap means tampering or an in-progress seal; stop at it.
            contiguous = []
            for i, r in enumerate(rows):
                if r["chain_seq"] != first + i:
                    break
                contiguous.append(r)
            cp = {
                "checkpoint_seq": (last["checkpoint_seq"] + 1) if last else 1,
                "first_chain_seq": first,
                "last_chain_seq": contiguous[-1]["chain_seq"],
                "head_entry_hash": contiguous[-1]["entry_hash"],
                "merkle_root": merkle_root([_leaf(r["entry_hash"]) for r in contiguous]).hex(),
                "prev_checkpoint_hash": last["checkpoint_hash"] if last else GENESIS_HASH,
            }
            body = _body(cp)
            cp["checkpoint_hash"] = hashlib.sha256(body).hexdigest()
            cp["signer_kid"] = self._signer.kid
            cp["signature"] = self._signer.sign(body)
            cur.execute("""INSERT INTO ledger_checkpoints (checkpoint_seq, first_chain_seq, last_chain_seq, head_entry_hash,
                               merkle_root, prev_checkpoint_hash, checkpoint_hash, signer_kid, signature)
                           VALUES (%(checkpoint_seq)s, %(first_chain_seq)s, %(last_chain_seq)s, %(head_entry_hash)s,
                                   %(merkle_root)s, %(prev_checkpoint_hash)s, %(checkpoint_hash)s, %(signer_kid)s,
                                   %(signature)s)""", cp)
            return cp

    def export(self, checkpoint_seq: int) -> dict:
        """The record to anchor externally (and to compare against later)."""
        with self._pool.connection() as conn, conn.cursor(row_factory=dict_row) as cur:
            cp = cur.execute("SELECT * FROM ledger_checkpoints WHERE checkpoint_seq = %s", (checkpoint_seq,)).fetchone()
        return {k: (v.isoformat() if hasattr(v, "isoformat") else v) for k, v in cp.items()}

    def prove(self, posting_seq: int) -> dict:
        """Inclusion proof for one posting against the checkpoint that covers it."""
        with self._pool.connection() as conn, conn.cursor(row_factory=dict_row) as cur:
            c = cur.execute("SELECT chain_seq, entry_hash FROM ledger_chain WHERE posting_seq = %s",
                            (posting_seq,)).fetchone()
            if c is None:
                raise LookupError(f"posting {posting_seq} is not sealed yet")
            cp = cur.execute("SELECT * FROM ledger_checkpoints WHERE %s BETWEEN first_chain_seq AND last_chain_seq",
                             (c["chain_seq"],)).fetchone()
            if cp is None:
                raise LookupError(f"posting {posting_seq} is not checkpointed yet")
            hashes = [r["entry_hash"] for r in cur.execute(
                "SELECT entry_hash FROM ledger_chain WHERE chain_seq BETWEEN %s AND %s ORDER BY chain_seq",
                (cp["first_chain_seq"], cp["last_chain_seq"])).fetchall()]
        idx = c["chain_seq"] - cp["first_chain_seq"]
        return {"posting_seq": posting_seq, "chain_seq": c["chain_seq"], "entry_hash": c["entry_hash"],
                "checkpoint_seq": cp["checkpoint_seq"], "leaf_index": idx, "tree_size": len(hashes),
                "merkle_root": cp["merkle_root"],
                "proof": [p.hex() for p in inclusion_proof(idx, [_leaf(h) for h in hashes])]}

    @staticmethod
    def check_proof(p: dict) -> bool:
        return verify_inclusion(p["leaf_index"], p["tree_size"], _leaf(p["entry_hash"]),
                                [bytes.fromhex(x) for x in p["proof"]], bytes.fromhex(p["merkle_root"]))


def verify_checkpoints(pool, verifier: HybridJwsVerifier, *, signer_owner: str = SWITCH_ID,
                       anchored: Optional[list[dict]] = None) -> list[str]:
    """Re-derive every checkpoint from the chain and check signatures and links. `anchored`
    (externally stored exports) are compared too: missing or altered ones mean history was
    rewritten or truncated."""
    failures: list[str] = []
    with pool.connection() as conn, conn.transaction(), conn.cursor(row_factory=dict_row) as cur:
        cur.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
        cps = cur.execute("SELECT * FROM ledger_checkpoints ORDER BY checkpoint_seq").fetchall()
        head = cur.execute("SELECT COALESCE(MAX(chain_seq), 0) AS h FROM ledger_chain").fetchone()["h"]
        prev_hash, next_first = GENESIS_HASH, 1
        for cp in cps:
            tag = f"checkpoint {cp['checkpoint_seq']}"
            if cp["first_chain_seq"] != next_first:
                failures.append(f"{tag}: range does not follow the previous checkpoint")
            if cp["prev_checkpoint_hash"] != prev_hash:
                failures.append(f"{tag}: not linked to previous checkpoint")
            body = _body(cp)
            if hashlib.sha256(body).hexdigest() != cp["checkpoint_hash"]:
                failures.append(f"{tag}: checkpoint hash mismatch")
            if not verifier.verify(signer_owner, body, cp["signature"]):
                failures.append(f"{tag}: signature invalid")
            rows = cur.execute("SELECT chain_seq, entry_hash FROM ledger_chain WHERE chain_seq BETWEEN %s AND %s "
                               "ORDER BY chain_seq", (cp["first_chain_seq"], cp["last_chain_seq"])).fetchall()
            if len(rows) != cp["last_chain_seq"] - cp["first_chain_seq"] + 1:
                failures.append(f"{tag}: chain entries missing (truncated or deleted history)")
            elif merkle_root([_leaf(r["entry_hash"]) for r in rows]).hex() != cp["merkle_root"]:
                failures.append(f"{tag}: Merkle root does not match the chain")
            elif rows[-1]["entry_hash"] != cp["head_entry_hash"]:
                failures.append(f"{tag}: head entry hash mismatch")
            prev_hash, next_first = cp["checkpoint_hash"], cp["last_chain_seq"] + 1
        if cps and head < cps[-1]["last_chain_seq"]:
            failures.append(f"chain head {head} is behind checkpoint {cps[-1]['checkpoint_seq']} "
                            f"(covers up to {cps[-1]['last_chain_seq']}): history truncated")
        by_seq = {c["checkpoint_seq"]: c for c in cps}
        for a in anchored or []:
            db = by_seq.get(a["checkpoint_seq"])
            if db is None or db["checkpoint_hash"] != a["checkpoint_hash"]:
                failures.append(f"anchored checkpoint {a['checkpoint_seq']} missing or altered in the database")
    return failures
