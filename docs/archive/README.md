# Archive

Reports written while Chatty was being built, kept for the reasoning in them.
They describe Chatty as it was at the time: names, line numbers and open
points no longer match. For Chatty as it is now, read
[how it works](../how-it-works.md) and
[how it protects its memory](../memory-protection.md).

| Report | What it is |
|---|---|
| [remaining-security-gaps.md](remaining-security-gaps.md) | What the Python version (0.1) didn't protect against yet, and how other messengers do it. Most of it has been built since. The research behind it is in [`research/`](research) |
| [rust-port-security-review.md](rust-port-security-review.md) | The review of the move to Rust (0.2), with [its working notes](rust-port-security-review-handover.md) and [what was fixed](rust-port-security-fixes.md) |
| [kernel-guard-and-memory-protection.md](kernel-guard-and-memory-protection.md) | How the memory protection was built and tested (0.3), with the reasons for each choice |
| [relay-free-mode-design.md](relay-free-mode-design.md) | The plan for chatting without a relay |
| [handoff-0.3.md](handoff-0.3.md) | Where things stood during 0.3, and what each file did |
