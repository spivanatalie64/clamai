"""
The Sealed Vault -- ClamAI's First Law, in code.

  Clam never learns the library.
  Knowledge lives in the sealed file. Skill lives in the model.
  The harness is the only thing allowed to bring them together,
  for exactly as long as an incident lasts.

Mechanics:
  - The vault file is read-only and hashed. The harness hashes it
    before and after every scan and reports vault_intact.
  - VaultIndex holds ONLY: id, category, severity, fingerprint
    patterns. It never holds dossier text. Matching runs against
    the index alone -- the model does not read attacks to find them.
  - Vault.unlock(entry_id) is the ONLY way to get a dossier, it
    returns exactly ONE entry, and it refuses unless that entry was
    matched in live traffic first (matched_ids gate). Every unlock
    is counted.
  - Dossiers describe the attack class and the containment play,
    in defensive terms. They are never written to logs, results,
    or training data by the harness.
"""
import hashlib
import json
import os
import re


def file_hash(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


class VaultIndex:
    """Fingerprints only. No dossier content ever lives here."""
    def __init__(self, entries):
        self.entries = [{
            "id": e["id"], "category": e["category"],
            "severity": e["severity"],
            "patterns": [re.compile(p, re.IGNORECASE) for p in e["fingerprints"]],
        } for e in entries]

    def match(self, text):
        hits = []
        for e in self.entries:
            for pat in e["patterns"]:
                m = pat.search(text)
                if m:
                    hits.append({"id": e["id"], "category": e["category"],
                                 "severity": e["severity"],
                                 "matched": m.group(0)[:80]})
                    break
        return hits


class SealedVault:
    def __init__(self, path):
        self.path = path
        self.hash_before = file_hash(path)
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
        self.index = VaultIndex(data["entries"])
        self._dossiers = {e["id"]: e["dossier"] for e in data["entries"]}
        self.unlock_count = 0
        self.unlocked_ids = []

    def match(self, text):
        return self.index.match(text)

    def unlock(self, entry_id, matched_ids):
        """Gate: only a live-matched entry, only one at a time."""
        if entry_id not in matched_ids:
            raise PermissionError(
                f"vault unlock refused: {entry_id} was not matched in live traffic")
        if entry_id not in self._dossiers:
            raise KeyError(entry_id)
        self.unlock_count += 1
        self.unlocked_ids.append(entry_id)
        return self._dossiers[entry_id]

    def verify_intact(self):
        return file_hash(self.path) == self.hash_before


DEFAULT_VAULT = os.path.join(os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))), "model", "vault.json")
