import argparse
import json
import os
import sys

from .log import AgentLog, TreeHead, check_consistency, check_inclusion


def _log(a):
    key = os.environ.get("AGENTLOG_KEY")
    return AgentLog(a.log, key.encode() if key else None)


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="agentlog", description="Verifiable audit log for AI agents.")
    p.add_argument("--log", default="agent.log.jsonl")
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("append"); s.add_argument("agent"); s.add_argument("action")
    s.add_argument("--data", default="{}", help="JSON object of extra fields")
    sub.add_parser("head", help="print a (signed if AGENTLOG_KEY set) tree head")
    s = sub.add_parser("verify-head"); s.add_argument("head_file")
    s = sub.add_parser("prove"); s.add_argument("seq", type=int)
    s = sub.add_parser("consistency"); s.add_argument("old_size", type=int)
    s = sub.add_parser("check", help="verify a proof JSON file offline"); s.add_argument("proof_file")
    a = p.parse_args(argv)

    if a.cmd == "check":
        with open(a.proof_file) as fh:
            pr = json.load(fh)
        ok = check_inclusion(pr) if "seq" in pr else check_consistency(pr)
        print("VALID" if ok else "INVALID")
        return 0 if ok else 1
    log = _log(a)
    if a.cmd == "append":
        print(log.append(a.agent, a.action, **json.loads(a.data)))
    elif a.cmd == "head":
        print(json.dumps(log.head().to_dict()))
    elif a.cmd == "verify-head":
        with open(a.head_file) as fh:
            ok = log.verify_head(TreeHead(**json.load(fh)))
        print("VALID" if ok else "TAMPERED")
        return 0 if ok else 1
    elif a.cmd == "prove":
        print(json.dumps(log.prove_inclusion(a.seq), indent=2))
    elif a.cmd == "consistency":
        print(json.dumps(log.prove_consistency(a.old_size), indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
