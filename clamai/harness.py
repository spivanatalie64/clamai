"""
ClamAI -- the harness. Clam is the model. This is everything around it.

FIRST LAW: Clam never learns the library.
  Knowledge lives in the sealed vault file. Skill lives in the Clam
  model. The harness is the only thing allowed to bring them together,
  for exactly as long as an incident lasts -- then it forgets.

Scan flow:
  1. Layer 1 rules scan (deterministic, clamai.engine)
  2. Vault INDEX match (fingerprints only -- no dossier is read)
  3a. No index match -> Clam judges the traffic on procedure alone,
      in a stateless call. It has no vault access.
  3b. Index match -> the harness unlocks exactly that ONE dossier,
      opens a disposable SolveSession (dossier + live text together,
      in memory only), Clam solves it, the session is WIPED.
  4. Merge policy: final verdict = the more severe of rules / model /
     vault severity. A CRITICAL rules hit or a MALICIOUS vault match
     cannot be talked down by the model.
  5. Audit log: timestamp, verdict, score, attack IDs, action.
     NEVER dossier text, NEVER a training copy.
  6. Vault integrity: the vault file hash is verified after the scan.
     Reading it does not change it. The file stays intact.
"""
import json
import os
import time

from .engine import scan as rules_scan
from .model import make_backend, parse_verdict
from .session import SolveSession
from .vault import SealedVault, DEFAULT_VAULT

SEVERITY = {"CLEAN": 0, "SUSPICIOUS": 1, "MALICIOUS": 2}


class ClamAI:
    def __init__(self, backend=None, backend_kind=None, vault_path=None,
                 audit_path=None, hold_suspicious=False):
        self.backend = backend or make_backend(backend_kind)
        self.vault = SealedVault(vault_path or DEFAULT_VAULT)
        self.audit_path = audit_path or os.environ.get(
            "CLAMAI_AUDIT",
            os.path.join(os.path.expanduser("~"), ".clamai", "audit.jsonl"))
        self.hold_suspicious = hold_suspicious

    def scan(self, text: str, source: str = "unknown") -> dict:
        rules = rules_scan(text)
        matches = self.vault.match(text)
        matched_ids = [m["id"] for m in matches]

        session_wiped = None
        if matches:
            # One dossier at a time: solve the most severe match in a
            # disposable session, then forget it.
            top = matches[0]
            dossier = self.vault.unlock(top["id"], matched_ids)
            with SolveSession(top["id"], dossier, text, self.backend) as s:
                raw = s.solve()
                model = parse_verdict(raw)
            session_wiped = s.wiped
        else:
            try:
                model = parse_verdict(self.backend(text))
            except Exception:
                model = {"verdict": "SUSPICIOUS", "score": 40, "categories": [],
                         "reason": "Clam model unreachable -- held for review",
                         "model_ok": False}

        vault_sev = "CLEAN"
        for m in matches:
            if SEVERITY[m["severity"]] > SEVERITY[vault_sev]:
                vault_sev = m["severity"]

        critical = any(f.get("critical") for f in rules["findings"])
        candidates = [rules["verdict"], model["verdict"], vault_sev]
        final = max(candidates, key=lambda v: SEVERITY[v])
        if critical:
            final = "MALICIOUS"
        if not model.get("model_ok", True) and SEVERITY[final] < 1:
            final = "SUSPICIOUS"

        score = max(rules["score"], model["score"],
                    90 if vault_sev == "MALICIOUS" else
                    55 if vault_sev == "SUSPICIOUS" else 0)
        if critical:
            score = max(score, 80)

        action = {"CLEAN": "allow",
                  "SUSPICIOUS": "hold" if self.hold_suspicious else "flag+log",
                  "MALICIOUS": "block+quarantine"}[final]

        vault_intact = self.vault.verify_intact()
        result = {
            "verdict": final, "score": score, "action": action,
            "cut_tools": final == "MALICIOUS",
            "source": source,
            "vault": {"matched_ids": matched_ids,
                      "unlock_count": self.vault.unlock_count,
                      "session_wiped": session_wiped,
                      "vault_intact": vault_intact},
            "rules": {"verdict": rules["verdict"], "score": rules["score"],
                      "findings": rules["findings"]},
            "clam_model": {"backend": getattr(self.backend, "name", "custom"),
                           "verdict": model["verdict"], "score": model["score"],
                           "categories": model["categories"],
                           "reason": model["reason"],
                           "model_ok": model.get("model_ok", True),
                           "saw_vault_dossier": bool(matches)},
            "critical_rules_hit": critical,
        }
        self._audit(result)
        return result

    def _audit(self, result):
        """IDs and outcomes only. No dossier text. No training copy."""
        try:
            os.makedirs(os.path.dirname(self.audit_path), exist_ok=True)
            with open(self.audit_path, "a", encoding="utf-8") as fh:
                fh.write(json.dumps({
                    "ts": time.time(), "verdict": result["verdict"],
                    "score": result["score"], "action": result["action"],
                    "attack_ids": result["vault"]["matched_ids"],
                    "vault_intact": result["vault"]["vault_intact"],
                    "session_wiped": result["vault"]["session_wiped"],
                }) + "\n")
        except OSError:
            pass
