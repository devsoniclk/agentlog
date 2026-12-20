# agentlog

**A tamper-evident, cryptographically verifiable audit log for AI agents.**

Autonomous agents now call tools, move money, edit code and send email. When something goes wrong, or when a regulator asks (the EU AI Act's Article 12 requires automatic, traceable logging for high-risk systems), *"here's our log file"* is not evidence, because anyone with write access can edit it.

`agentlog` uses the same construction that secures the web's certificates, **Certificate Transparency (RFC 9162) Merkle trees**, to make agent logs provable:

- **Tree heads.** One 32-byte root commits to every action ever logged. You can sign it with HMAC and publish it, email it or anchor it anywhere.
- **Inclusion proofs.** Prove "the agent did X at step 41" with about log₂(n) hashes, without revealing the rest of the log.
- **Consistency proofs.** Prove that today's log is an append-only extension of yesterday's, so nothing was edited, deleted or reordered.
- **Offline verification.** Auditors verify proofs with no access to your systems.

It has zero dependencies and is pure Python 3.9+. Every inclusion and consistency proof for trees of up to 33 leaves is checked in the test suite.

## Install

```bash
pip install git+https://github.com/devsoniclk/agentlog
```

## Python

```python
from agentlog import AgentLog, check_inclusion, check_consistency

log = AgentLog("agent.log.jsonl", key=b"hmac-secret")
log.append("billing-agent", "tool_call", tool="stripe.refund", args={"charge": "ch_123", "amount": 4200})
log.append("billing-agent", "llm_response", model="claude-opus-5-5", tokens=812)

head = log.head()                    # publish this somewhere you don't control
proof = log.prove_inclusion(0)       # hand this to an auditor
assert check_inclusion(proof)

# later...
assert log.verify_head(head)         # False if any past line was altered
assert check_consistency(log.prove_consistency(head.size))
```

## CLI

```bash
agentlog append planner tool_call --data '{"tool":"shell","cmd":"ls"}'
AGENTLOG_KEY=secret agentlog head > head.json
agentlog prove 0 > proof.json && agentlog check proof.json        # VALID
agentlog verify-head head.json                                   # VALID / TAMPERED
```

## Integrating with agent frameworks

Wrap your tool dispatcher:

```python
def call_tool(name, args):
    seq = log.append(agent_id, "tool_call", tool=name, args=args)
    result = TOOLS[name](**args)
    log.append(agent_id, "tool_result", ref=seq, ok=True)
    return result
```

## Threat model

agentlog detects any modification of history **after a tree head has left the writer's control**. It cannot stop a fully compromised writer from logging lies in real time. Publish heads frequently: to a second party, a git repo, a timestamping service or a blockchain.

## Roadmap

- [ ] Ed25519 / ML-DSA signed tree heads (asymmetric, so verifiers need no secret)
- [ ] RFC 3161 timestamp anchoring
- [ ] OpenTelemetry span exporter and MCP middleware
- [ ] Witness / gossip protocol for multiple observers

## License

MIT

## Tests

```bash
python3 -m unittest discover -s tests
```
