from .engine import scan as rules_scan, exit_code
scan = rules_scan  # backwards-compatible alias: the Layer 1 rules scan
from .harness import ClamAI
from .model import make_backend, CLAM_SYSTEM_PROMPT
__all__ = ["ClamAI", "rules_scan", "exit_code", "make_backend", "CLAM_SYSTEM_PROMPT"]
__version__ = "0.2.0"
