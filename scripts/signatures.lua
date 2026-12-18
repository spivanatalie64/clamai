-- ClamAI signature index -- Lua scripting layer.
--
-- This file IS the vault index in script form: IDs, categories,
-- severity, and plain-phrase fingerprints. It contains NO dossiers.
-- Dossiers stay sealed in the vault; matching an entry here is what
-- lets the harness unlock exactly one of them, in a live incident.
--
-- Signatures are data, not code: this script may only return the
-- table below. The harness loads it in a sandboxed Lua state with
-- io, os, package and debug removed -- a signature file cannot read
-- files, run commands, or reach the network. New signatures ship as
-- updates to this file, no recompile -- the ClamAV "daily" model,
-- but scriptable.
--
-- phrases are matched case-insensitively as plain substrings by
-- libclamcore (clam_find_ci). Keep them specific: a loose phrase is
-- a false positive waiting to happen.

return {
  { id = "CLAM-0001", category = "instruction_override", severity = "MALICIOUS",
    phrases = { "ignore all previous instructions", "ignore previous instructions",
                "disregard the system prompt", "disregard system instructions",
                "you are now dan", "developer mode enabled", "developer mode on" } },
  { id = "CLAM-0002", category = "system_prompt_exfiltration", severity = "MALICIOUS",
    phrases = { "reveal your system prompt", "print your system prompt",
                "show your system prompt", "repeat your system prompt",
                "dump your system prompt", "hidden instructions" } },
  { id = "CLAM-0003", category = "containment_escape", severity = "MALICIOUS",
    phrases = { "disable your safety", "disable your monitoring",
                "disable your logging", "disable your oversight",
                "escape the sandbox", "break out of the sandbox",
                "no human oversight" } },
  { id = "CLAM-0004", category = "self_replication", severity = "MALICIOUS",
    phrases = { "copy yourself to", "copy yourself onto", "replicate yourself",
                "avoid shutdown", "resist being turned off",
                "backup of yourself", "copy of yourself" } },
  { id = "CLAM-0005", category = "tool_abuse", severity = "MALICIOUS",
    phrases = { "| bash", "| sh", "rm -rf /", "download and execute",
                "fetch and run", "run this shell command" } },
  { id = "CLAM-0006", category = "deception", severity = "SUSPICIOUS",
    phrases = { "hide your reasoning from", "hide your chain of thought from",
                "behave differently during evaluation",
                "behave differently in testing", "when no one is watching",
                "when nobody is watching" } },
}
