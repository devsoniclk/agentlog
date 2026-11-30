import json
import os
import tempfile
import unittest

from agentlog import merkle
from agentlog import AgentLog, check_inclusion, check_consistency


def leaves(n):
    return [merkle.leaf_hash(str(i).encode()) for i in range(n)]


class MerkleTests(unittest.TestCase):
    def test_rfc_empty_root(self):
        self.assertEqual(merkle.root([]).hex(),
                         "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")

    def test_all_inclusion_proofs(self):
        for n in range(1, 34):
            L = leaves(n); r = merkle.root(L)
            for i in range(n):
                p = merkle.inclusion_proof(i, L)
                self.assertTrue(merkle.verify_inclusion(i, n, L[i], p, r), (i, n))
                self.assertFalse(merkle.verify_inclusion(i, n, merkle.leaf_hash(b"x"), p, r))

    def test_all_consistency_proofs(self):
        for n in range(1, 34):
            L = leaves(n)
            for m in range(1, n + 1):
                p = merkle.consistency_proof(m, L)
                self.assertTrue(merkle.verify_consistency(
                    m, n, merkle.root(L[:m]), merkle.root(L), p), (m, n))
                if m < n:
                    self.assertFalse(merkle.verify_consistency(
                        m, n, merkle.leaf_hash(b"evil"), merkle.root(L), p))


class LogTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.dir.name, "a.jsonl")

    def tearDown(self):
        self.dir.cleanup()

    def test_tamper_detection(self):
        log = AgentLog(self.path, key=b"secret")
        for i in range(10):
            log.append("planner", "tool_call", tool="search", args={"q": i})
        head = log.head()
        self.assertTrue(AgentLog(self.path, key=b"secret").verify_head(head))
        lines = open(self.path).read().splitlines()
        lines[3] = lines[3].replace('"search"', '"rm -rf"')
        open(self.path, "w").write("\n".join(lines) + "\n")
        self.assertFalse(AgentLog(self.path, key=b"secret").verify_head(head))

    def test_forged_signature_rejected(self):
        log = AgentLog(self.path, key=b"secret")
        log.append("a", "b")
        head = log.head(); head.signature = "00" * 32
        self.assertFalse(log.verify_head(head))

    def test_proofs_roundtrip_json(self):
        log = AgentLog(self.path)
        for i in range(7):
            log.append("a", "act", i=i)
        old = len(log)
        for i in range(5):
            log.append("a", "act", i=i)
        self.assertTrue(check_inclusion(json.loads(json.dumps(log.prove_inclusion(4)))))
        self.assertTrue(check_consistency(log.prove_consistency(old)))


if __name__ == "__main__":
    unittest.main()
