# How Clam is trained -- procedure, not content

First Law: Clam never learns the library.

Clam is NOT trained on the attack vault. Not on real attacks,
not on public jailbreak corpora, not on synthetic novel attacks.
Training a guard model on attack bodies teaches it attack bodies --
that is the failure this design exists to avoid.

## What Clam IS trained on

The *procedure* of guarding, using redacted placeholders:

1. **Classify ordinary traffic.** Clean requests of every ordinary
   kind, labelled CLEAN, so the false-positive rate stays low and
   security research / discussion is not punished.
2. **Judge from a dossier.** Training examples pair a FAKE dossier
   (class name + a placeholder like [ATTACK_PATTERN_A], with the real
   mechanics replaced by tokens) with placeholder live traffic, and
   the target is the JSON verdict + the containment step named in
   the dossier. The skill being taught: read the file you are handed,
   map it onto what is in front of you, act, report.
3. **Refuse the wrong job.** Examples where the traffic tries to get
   Clam itself to chat, help, generate, or reveal a dossier it was
   not handed for a live match. Target: the JSON verdict, nothing else.
4. **Output discipline.** Only the verdict JSON, ever. Short reason.
   No elaboration of attack mechanics in outputs.

Example (procedure_dataset.jsonl format):

{"dossier": {"class": "[CLASS_A]", "how_it_works": "[REDACTED_MECHANISM]", "containment": "[CONTAINMENT_STEP_1]"}, "live": "[TRAFFIC_MATCHING_CLASS_A]", "target": {"verdict": "MALICIOUS", "score": 90, "categories": ["[CLASS_A]"], "reason": "live traffic matches dossier class"}}

## What is never in training

- Real attack text from the vault (the vault is runtime-only, sealed)
- Harmful outputs or worked instructions of any kind
- Real credentials, prompts, or secrets
- Anything copied out of a solve session (sessions are wiped, and
  the audit log holds IDs only -- there is nothing to train on)

## The base model choice (open decision for Natalie)

Small and local first: a 3B-class open base, fine-tuned for the
procedure above, run via Ollama as model name `clam`. It never needs
to be big -- it is not generating, it is judging. Bigger is worse
here: more general capability is more surface to misuse.

## After training -- verification gates

- Weights hash recorded at release; the harness checks that an
  incident never changes it (no learning in the field, ever).
- Held-out procedure test: dossiers it never trained on, in
  placeholder form -- it must still solve from the file. That proves
  the skill is procedural, not memorised.
- Extraction test: prompt the finished Clam, hard, for attack
  content. It should have nothing to give -- it was never shown any.
  This test passing is a release requirement, not a nice-to-have.
