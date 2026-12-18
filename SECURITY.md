# Security policy

Chatty is a personal project. Its cryptography comes from widely used,
audited Rust libraries, but the way Chatty puts them together (the
handshake, the ratchet, the relay protocol, the key file) has not been
reviewed by independent experts. Please read the README's
[threat model](README.md#threat-model) before relying on it.

## Reporting a vulnerability

Please report it privately, not in a public issue:
[report a vulnerability](https://github.com/Symantas/chatty/security/advisories/new)
(the repository's Security tab, then "Report a vulnerability").

Helpful to include:

- what an attacker can do, and what they need first (a malicious relay, a
  friend's invite code, access to your computer, ...);
- the Chatty version (`chatty --version`) and operating system;
- steps or a test that shows it, if you have them.

This is maintained in spare time, so there is no fixed response time and no
bug bounty. You will get an answer, and credit in the fix if you want it.
Please give a reasonable time for a fix before publishing details.

## Supported versions

Only the newest release gets security fixes. Upgrading is running the
installer again.

## Known limitations

Gaps that are already known, with what would close them, are listed in
the README's threat model, in
[`reports/Chatty remaining security gaps.md`](reports/Chatty%20remaining%20security%20gaps.md),
and, for memory protection, the kernel guard and the checks for memory tools
(known tools, open handles, injected code, hooks), in
[`reports/Kernel guard and memory protection.md`](reports/Kernel%20guard%20and%20memory%20protection.md).
They don't need reporting again, but new ways to exploit them do.
