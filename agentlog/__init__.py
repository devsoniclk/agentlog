"""agentlog: verifiable, tamper-evident audit logs for AI agents."""
from .log import AgentLog, TreeHead, check_consistency, check_inclusion

__all__ = ["AgentLog", "TreeHead", "check_inclusion", "check_consistency"]
__version__ = "0.1.0"
