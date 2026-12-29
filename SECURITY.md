# Security policy

Chatty is a personal project. Its cryptography comes from widely used,
audited Rust libraries, but the way Chatty puts them together (the
handshake, the ratchet, the protocol between friends, the key file) has not been
reviewed by independent experts. Please read the
[threat model](docs/how-it-works.md#threat-model) before relying on it.

## Reporting a vulnerability

Please report it privately, not in a public issue:
[report a vulnerability](https://github.com/Symantas/chatty/security/advisories/new)
(the repository's Security tab, then "Report a vulnerability").

Helpful to include:

- what an attacker can do, and what they need first (a place in the network, a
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

What Chatty doesn't protect against is listed in its
[threat model](docs/how-it-works.md#threat-model), with the
[known gaps](docs/how-it-works.md#known-gaps) and what would close them.
[How Chatty protects its memory](docs/memory-protection.md#what-this-cant-stop)
has the same for malware and administrators on your own computer. These don't
need reporting again, but new ways to exploit them do.
