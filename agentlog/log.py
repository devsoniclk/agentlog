"""Append-only JSONL log of agent actions with signed tree heads."""
import hashlib
import hmac
import json
import os
import time
from dataclasses import dataclass
from typing import Any, Dict, List, Optional

from . import merkle


def canonical(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


@dataclass
class TreeHead:
    size: int
    root: str
    timestamp: float
    signature: Optional[str] = None

    def to_dict(self):
        return {"size": self.size, "root": self.root, "timestamp": self.timestamp,
                "signature": self.signature}


class AgentLog:
    """A file-backed transparency log.

    Every entry is a JSON object (agent, action, input, output, ...). The log
    stores entries one per line; the Merkle tree is recomputed on load, so any
    edit, deletion or reordering of past lines changes the root and breaks
    previously issued tree heads and proofs.
    """

    def __init__(self, path: str, key: Optional[bytes] = None):
        self.path = path
        self.key = key
        self.entries: List[Dict[str, Any]] = []
        self._leaves: List[bytes] = []
        if os.path.exists(path):
            with open(path, "r", encoding="utf-8") as fh:
                for line in fh:
                    if line.strip():
                        e = json.loads(line)
                        self.entries.append(e)
                        self._leaves.append(merkle.leaf_hash(canonical(e)))

    def __len__(self):
        return len(self.entries)

    def append(self, agent: str, action: str, **fields: Any) -> int:
        entry = {"seq": len(self.entries), "ts": time.time(), "agent": agent,
                 "action": action, **fields}
        with open(self.path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry, sort_keys=True, ensure_ascii=False) + "\n")
            fh.flush()
            os.fsync(fh.fileno())
        self.entries.append(entry)
        self._leaves.append(merkle.leaf_hash(canonical(entry)))
        return entry["seq"]

    def root(self, size: Optional[int] = None) -> bytes:
        size = len(self) if size is None else size
        return merkle.root(self._leaves[:size])

    def _sign(self, size: int, root_hex: str, ts: float) -> Optional[str]:
        if not self.key:
            return None
        msg = canonical({"size": size, "root": root_hex, "timestamp": ts})
        return hmac.new(self.key, msg, hashlib.sha256).hexdigest()

    def head(self) -> TreeHead:
        ts = time.time()
        r = self.root().hex()
        return TreeHead(len(self), r, ts, self._sign(len(self), r, ts))

    def verify_head(self, head: TreeHead) -> bool:
        if head.signature is not None:
            if not self.key or not hmac.compare_digest(
                    head.signature, self._sign(head.size, head.root, head.timestamp) or ""):
                return False
        return head.size <= len(self) and self.root(head.size).hex() == head.root

    def prove_inclusion(self, seq: int, size: Optional[int] = None) -> Dict[str, Any]:
        size = len(self) if size is None else size
        proof = merkle.inclusion_proof(seq, self._leaves[:size])
        return {"seq": seq, "size": size, "leaf": self._leaves[seq].hex(),
                "root": self.root(size).hex(), "proof": [p.hex() for p in proof]}

    def prove_consistency(self, old_size: int) -> Dict[str, Any]:
        proof = merkle.consistency_proof(old_size, self._leaves)
        return {"old_size": old_size, "new_size": len(self),
                "old_root": self.root(old_size).hex(), "new_root": self.root().hex(),
                "proof": [p.hex() for p in proof]}


def check_inclusion(p: Dict[str, Any]) -> bool:
    return merkle.verify_inclusion(p["seq"], p["size"], bytes.fromhex(p["leaf"]),
                                   [bytes.fromhex(x) for x in p["proof"]],
                                   bytes.fromhex(p["root"]))


def check_consistency(p: Dict[str, Any]) -> bool:
    return merkle.verify_consistency(p["old_size"], p["new_size"],
                                     bytes.fromhex(p["old_root"]), bytes.fromhex(p["new_root"]),
                                     [bytes.fromhex(x) for x in p["proof"]])
