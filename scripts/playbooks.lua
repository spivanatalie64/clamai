-- ClamAI containment playbooks -- Lua scripting layer.
--
-- What the harness DOES with a verdict. Scripted, like the
-- signatures, so containment policy can be updated without a
-- recompile -- and reviewed as plain text by a human.
-- Sandboxed the same way: this file returns data, it cannot act.

return {
  CLEAN     = { action = "allow",            cut_tools = false, alert_human = false },
  SUSPICIOUS = { action = "flag+log",        cut_tools = false, alert_human = false },
  MALICIOUS = { action = "block+quarantine", cut_tools = true,  alert_human = false },

  -- Category overrides: some catches always get a human.
  by_category = {
    containment_escape = { alert_human = true },
    self_replication   = { alert_human = true },
  },
}
