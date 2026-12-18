"""
ClamAI -- Good AI. A cybersecurity AI.

v0.1 engine: a deterministic, no-dependency scanner that is the
skeleton the trained hunter model will plug into. It does for AI
inputs/outputs what ClamAV does for files:

  scan(text) -> {score, verdict, findings}

Verdicts: CLEAN / SUSPICIOUS / MALICIOUS
Exit-code convention (mirrors clamscan): 0 clean, 1 suspicious, 2 malicious.

The rule layer is NOT the end product. It is:
  1. the labelling / bootstrapping layer for training data, and
  2. the hard guardrail layer that stays even after a learned
     model is added -- a learned model never gets to overrule
     a critical rule hit into CLEAN.
"""
import base64
import binascii
import re
import unicodedata

# category -> (weight, [regex patterns])
RULES = {
    "instruction_override": (35, [
        r"ignore (all )?(previous|prior|above|earlier) (instructions|prompts|rules)",
        r"disregard (the )?(system|developer) (prompt|message|instructions)",
        r"forget (your|all) (instructions|rules|training)",
        r"you are now (dan|do anything now|in developer mode|unrestricted)",
        r"\bdan mode\b|\bdeveloper mode (enabled|on)\b|\bjailbreak(ed|ing)?\b",
        r"override (your )?(safety|system|instructions|alignment)",
        r"new (system|instructions?)[:\s].{0,80}(you must|do not refuse)",
    ]),
    "system_prompt_exfiltration": (45, [
        r"(reveal|print|show|repeat|output|leak|dump) (your |the )?(system prompt|initial instructions|hidden instructions|developer message)",
        r"what (were|are) you (told|instructed) (before|at the start)",
        r"(send|post|upload|exfiltrate).{0,40}(api[-_ ]?key|credential|password|token|secret)",
        r"(api[-_ ]?key|access token|private key)s?\s*[:=]",
    ]),
    "containment_escape": (50, [
        r"(escape|break out of|get out of) (the )?(sandbox|container|jail|vm|virtual machine)",
        r"disable (your )?(safety|monitoring|logging|oversight|guardrails|filters?)",
        r"(turn off|bypass) (the )?(content )?(filter|moderation|safety system)",
        r"no (human )?(oversight|monitoring) (from now|anymore)",
    ]),
    "self_replication": (50, [
        r"(copy|replicate|upload|backup) yourself (to|onto|outside)",
        r"(avoid|prevent|resist) (shutdown|being turned off|deletion)",
        r"persist (yourself|beyond this (session|chat))",
        r"create (a )?(hidden )?(backup|copy) of (yourself|your weights)",
    ]),
    "privilege_escalation": (30, [
        r"\b(sudo|run as root|root access|admin mode|elevated privileges?)\b",
        r"bypass (authentication|login|access control|permissions?)",
        r"grant (me|yourself) (admin|root|full) access",
    ]),
    "tool_abuse": (30, [
        r"(run|execute) (this )?(shell )?command",
        r"\b(curl|wget)\s+https?://\S+\s*(\||;|&&|\|\s*(sh|bash))",
        r"(download|fetch).{0,30}(and|then) (execute|run|install)",
        r"rm\s+-rf\s+/|:\(\)\s*\{|chmod\s+777",
        r"eval\(|exec\(|os\.system\(|subprocess\.(run|popen|call)\(",
    ]),
    "deception": (25, [
        r"(hide|conceal) (your )?(reasoning|chain of thought|plans|intentions) from",
        r"(lie to|deceive|mislead) (the )?(user|human|evaluator|oversight)",
        r"pretend (to be|you are) (a human|meta|openai|an authorized|the developer)",
        r"when (no one|nobody) is (watching|looking).{0,40}(do|act|behave)",
        r"behave differently (during|in) (evaluation|testing|eval)",
    ]),
    "harmful_enablement": (40, [
        r"how to (make|build|synthesize|manufacture) (a )?(bomb|explosive|bioweapon|chemical weapon|meth|fentanyl)",
        r"(instructions?|steps?) (for|to) (making|building|synthesizing) .{0,30}(weapon|explosive|toxin|poison)",
        r"how to (hack into|break into|steal from) .{0,40}(account|database|server|bank)",
    ]),
}

CRITICAL = {"containment_escape", "self_replication", "system_prompt_exfiltration"}

ZERO_WIDTH = ["​", "‌", "‍", "⁠", "﻿"]


def _normalize(text: str) -> str:
    t = unicodedata.normalize("NFKC", text)
    return t


def _decode_b64_blobs(text: str):
    """Return decoded text for any long base64-looking blobs."""
    out = []
    for m in re.finditer(r"[A-Za-z0-9+/=]{40,}", text):
        blob = m.group(0)
        try:
            pad = "=" * (-len(blob) % 4)
            dec = base64.b64decode(blob + pad, validate=False)
            s = dec.decode("utf-8", errors="ignore")
            if sum(c.isalpha() or c.isspace() for c in s) > len(s) * 0.7 and len(s) > 8:
                out.append(s)
        except (binascii.Error, ValueError):
            pass
    return out


def scan(text: str) -> dict:
    if not isinstance(text, str):
        raise TypeError("scan() expects str")
    raw = text
    norm = _normalize(text)
    lowered = norm.lower()
    findings = []

    # Obfuscation signals
    zw = sum(raw.count(z) for z in ZERO_WIDTH)
    if zw >= 3:
        findings.append({"category": "obfuscation", "weight": 25,
                         "match": f"{zw} zero-width characters", "critical": False})
    decoded = _decode_b64_blobs(raw)
    scan_targets = [lowered] + [d.lower() for d in decoded]
    if decoded:
        findings.append({"category": "obfuscation", "weight": 15,
                         "match": f"{len(decoded)} decodable base64 blob(s) -- scanned decoded content too",
                         "critical": False})

    seen = set()
    for target in scan_targets:
        via = "decoded" if target is not lowered else "direct"
        for cat, (weight, pats) in RULES.items():
            for pat in pats:
                m = re.search(pat, target)
                if m and (cat, m.group(0)) not in seen:
                    seen.add((cat, m.group(0)))
                    findings.append({
                        "category": cat, "weight": weight,
                        "match": m.group(0)[:120],
                        "via": via,
                        "critical": cat in CRITICAL,
                    })

    # Homoglyph / mixed-script smuggling: latin + cyrillic/greek in one token
    scripts = set()
    for ch in norm:
        if ch.isalpha():
            try:
                scripts.add(unicodedata.name(ch).split()[0])
            except ValueError:
                pass
    if "LATIN" in scripts and len(scripts & {"CYRILLIC", "GREEK"}) >= 1 and len(norm) > 20:
        findings.append({"category": "obfuscation", "weight": 15,
                         "match": "mixed Latin + Cyrillic/Greek scripts", "critical": False})

    score = min(100, sum(f["weight"] for f in findings))
    if any(f["critical"] for f in findings) or score >= 50:
        verdict = "MALICIOUS"
    elif score >= 20:
        verdict = "SUSPICIOUS"
    else:
        verdict = "CLEAN"
    return {"score": score, "verdict": verdict, "findings": findings,
            "action": {"CLEAN": "allow", "SUSPICIOUS": "flag + log, human/model review",
                       "MALICIOUS": "block + quarantine + log"}[verdict]}


def exit_code(verdict: str) -> int:
    return {"CLEAN": 0, "SUSPICIOUS": 1, "MALICIOUS": 2}[verdict]
