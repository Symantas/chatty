# Hiding Communication Metadata from the Relay (Chatty)

Context: Chatty's single relay authenticates each client by username + signature and routes ciphertext by recipient username, so it sees sender, recipient, timing and size of every message (and group fan-out makes group membership visible as N simultaneous pairwise sends). TLS only protects against network observers.

## Signal's Sealed Sender, private contact discovery and usernames

### Takeaway
Sealed Sender removes the sender's identity from the envelope the server sees (the server still sees recipient, timing, size and IP), but Martiny et al. (NDSS 2021) showed that statistical disclosure attacks, powered by automatic delivery receipts, can link sealed-sender users in as few as 5 messages. It is a cheap, incremental measure, not a hard metadata guarantee.

### Cited Findings
- Sealed Sender was announced 29 Oct 2018. Clients periodically fetch a short-lived **sender certificate** from the service (phone number, identity public key, expiry). The message is encrypted with the Signal Protocol, the sender certificate is placed inside, and the whole thing is encrypted again to the recipient's identity key, then delivered **without authenticating the sender to the server**. — [Signal blog: Sealed Sender](https://signal.org/blog/sealed-sender/)
- For abuse control the sender presents a 96-bit **delivery token** derived from the recipient's profile key, so by default only contacts holding the profile key can send sealed-sender messages. The server sees the recipient and checks the token but "shouldn't need to know who the sender is." — [Signal blog: Sealed Sender](https://signal.org/blog/sealed-sender/)
- Signal itself called it an incremental step and said "additional resistance to traffic correlation via timing attacks and IP addresses" was left for future work. — [Signal blog: Sealed Sender](https://signal.org/blog/sealed-sender/)
- Martiny, Kaptchuk, Aviv, Roche, Wustrow, "Improving Signal's Sealed Sender" (NDSS 2021): a statistical disclosure attack (SDA) that uses **delivery receipts, which are on by default**, lets the service link sealed-sender users "in as few as 5 messages." The attack runs at the application layer, so Tor or a VPN does not stop it. — [NDSS 2021 paper page](https://www.ndss-symposium.org/ndss-paper/improving-signals-sealed-sender/)
- Their fix introduces a simulation-based definition of one-sided anonymity over a sequence of messages. The mitigations use ephemeral per-conversation identities/mailboxes ("sealed conversations"), and they estimate the main mitigation at under $40/month for millions of users. — [NDSS 2021 paper page](https://www.ndss-symposium.org/ndss-paper/improving-signals-sealed-sender/)
- Private contact discovery: Signal runs contact discovery inside Intel SGX enclaves so the service cannot see users' address books. — [Signal blog: private contact discovery](https://signal.org/blog/private-contact-discovery/). SGX is exposed to side-channel attacks that could reveal which numbers are queried. — [Proton: Is Signal safe?](https://proton.me/blog/is-signal-safe) (secondary source)
- Usernames / phone number privacy launched in February 2024. Users can hide their number and turn off discovery by number. Usernames are unique and must end in two or more digits. — [Signal blog: usernames](https://signal.org/blog/phone-number-privacy-usernames/); [Signal Support: deeper dive](https://support.signal.org/hc/en-us/articles/6829998083994-Phone-Number-Privacy-and-Usernames-Deeper-Dive)

### Inferences
- Chatty could copy the Sealed Sender structure fairly directly: (1) authenticate the *connection* only to prove membership (or use per-recipient delivery tokens), (2) put the sender's identity and signature inside the E2E ciphertext, and (3) have the relay route by recipient only. On its own this hides little from a relay with a handful of users. With ~5 friends, timing correlation (A's socket sends, B receives, B replies) plus the connection's IP/session reveals the sender almost immediately. The Martiny result makes this worse, not better, in a tiny anonymity set.
- If Chatty adds sealed sending, it must also stop the authenticated login session from linking to sends. That means sends over a separate unauthenticated connection, or at least not tied to the logged-in session. Automatic read/delivery receipts also leak, per Martiny.
- Usernames and contact discovery are mostly irrelevant to Chatty: friends exchange identities out of band, and the relay already knows the full user list.

### Gaps
- I did not fetch the full Martiny paper, so the exact mitigation names and parameters (e.g., the "one-way/two-way sealed conversation" details) are only summarized from the abstract page.
- I found no primary source on whether Signal has deployed the Martiny mitigations (as of 2026).

## Onion routing, Tor onion services, SimpleX, mixnets, cover traffic, padding, constant-rate

### Takeaway
Tor onion services hide client IP/location from the relay but not the application-level identifiers or timing the relay sees. SimpleX removes user identifiers from the server by using per-contact unidirectional queues with separate sender and recipient IDs plus fixed 16 KB blocks. Mixnets (Loopix/Nym) add per-hop delays and cover traffic to beat global observers, at the cost of seconds of latency and infrastructure a small project cannot run meaningfully. Padding and constant-rate cover traffic are the cheap building blocks.

### Cited Findings
**Tor-based P2P messengers**
- Cwtch: "All communication in Cwtch is end-to-end encrypted and takes place over Tor v3 onion services". Groups go through **untrusted servers** that are designed not to learn meaningful metadata. The alpha shipped Feb 2019, from Open Privacy Research Society. — [Cwtch security handbook](https://docs.cwtch.im/security/intro)
- Cwtch status/funding: in May 2022 Open Privacy said its funding was "not enough to support all our staff continuing on through the year" and it would continue with reduced capacity. Plans included "hybrid groups" (moving away from server-dependent groups) and a bot framework (Imp). — [Discreet Log #30](https://openprivacy.ca/discreet-log/30-future-plans/). A secondary summary says components kept getting updates into 2024–2025, with volunteer-heavy development — [Open Privacy gitea](https://git.openprivacy.ca/cwtch.im) (not independently verified; treat as "maintained, low capacity").
- Tor Project's onion services ecosystem page lists Briar, Cwtch, OnionShare (chat), Quiet ("No servers") and Ricochet Refresh as onion-service messaging apps. — [Tor onion services ecosystem: messaging](https://onionservices.torproject.org/apps/messaging/)
- Ricochet Refresh (maintained by Blueprint for Free Speech) is a P2P messenger in which each user is an onion service. It moved to v3 onion services, and a 3.1.0-alpha.0 release was announced in November 2025. — [Tor forum release post](https://forum.torproject.org/t/new-release-ricochet-refresh-3-1-0-alpha-0/20860); [ricochetrefresh.net](https://www.ricochetrefresh.net/)
- Briar: I found no 2025–2026 primary source on its maintenance status in this pass (see Gaps).

**SimpleX (queue-based, no user IDs)**
- SimpleX uses no global user identifiers, not even random ones. Each contact has its own set of **unidirectional queues**, and each queue has separate credentials for sender and recipient. — [simplex-chat GitHub](https://github.com/simplex-chat/simplex-chat); [SimpleX messaging page](https://simplex.chat/messaging/)
- SMP spec: a queue has a recipient ID (RID) and a different sender ID (SID) "to prevent the correlation of senders and recipients commands." The router knows only these per-queue IDs and keys. — [SMP protocol spec](https://github.com/simplex-chat/simplexmq/blob/stable/protocol/simplex-messaging.md)
- All transport blocks are a fixed **16,384 bytes** to hide message sizes and counts. — [SMP protocol spec](https://github.com/simplex-chat/simplexmq/blob/stable/protocol/simplex-messaging.md)
- Private message routing: a **2-hop proxy**. The sender connects to a proxy router of its own choosing, which forwards to the recipient's router. The proxy sees the sender's connection but not the destination queue content, and the destination router does not see the sender's IP/session. The spec warns not to combine certain roles on one operator. — [SMP protocol spec](https://github.com/simplex-chat/simplexmq/blob/stable/protocol/simplex-messaging.md)
- SMP servers keep messages in memory and persist only queue records. Since SMP v2, message metadata such as the server receive time (rounded to one second) goes to recipients inside an encrypted envelope. — [SimpleX (via search summary of project docs)](https://github.com/simplex-chat/simplex-chat)
- Stated limitations: no protection against compromised endpoints, and traffic correlation is possible if both transport encryption and queue records are exposed. — [SMP protocol spec](https://github.com/simplex-chat/simplexmq/blob/stable/protocol/simplex-messaging.md)

**Mixnets**
- Loopix (Piotrowska et al., USENIX Security 2017): **Poisson mixing** (independent exponential per-message delays at each mix), stratified topology, and **self-injected loop cover traffic** that both creates cover and detects active (n-1) attacks. Providers mediate access and store messages for offline users. Mixes handle >300 msg/s with <1.5 ms added processing overhead, and end-to-end latency is "on the order of seconds." — [USENIX Security '17 Loopix](https://www.usenix.org/conference/usenixsecurity17/technical-sessions/presentation/piotrowska)
- Nym (a production descendant of Loopix): NymVPN "Mixnet mode" uses 5 hops (entry gateway, 3 mix nodes, exit gateway) with identically sized **Sphinx** packets that are batched and shuffled. Cover packets are real Sphinx packets with empty payloads that nodes cannot tell apart from real ones. There is also a 2-hop "Fast mode" (WireGuard-based) without mixing. — [Nym docs: mixnet mode](https://nym.com/docs/network/mixnet-mode); [Nym docs: cover traffic](https://nym.com/docs/network/mixnet-mode/cover-traffic)

**Padding**
- Padmé (Nikitin et al., PoPETs 2019, "Reducing Metadata Leakage from Encrypted Files and Communication with PURBs") limits length leakage to O(log log M) bits, like padding to a power of two, but with at most 12% overhead (≤6% at 1 MB, ≤3% at 1 GB). — [PoPETs 2019](https://petsymposium.org/popets/2019/popets-2019-0056.php); [Padmé blog](https://lbarman.ch/blog/padme/). Sequoia-OpenPGP implements Padmé — [docs.rs](https://docs.rs/sequoia-openpgp/latest/sequoia_openpgp/serialize/stream/padding/fn.padme.html)

### Inferences
- **Running the relay as a Tor onion service** hides clients' IP addresses and locations from the relay (and from its host/VPS provider) and removes the need for a public IP/DNS name. It does **not** hide usernames, login signatures, recipient routing, timing or sizes from the relay. On its own it protects "where are they" rather than "who talks to whom."
- **SimpleX-style queue IDs** are the most transferable idea for Chatty: replace "route to username" with "deposit into opaque queue ID Q" where each pair (or each direction) has random IDs agreed inside the E2E channel, and the recipient reads via a different ID. Then the relay stores per-queue blobs without names. But if the relay also sees one authenticated long-lived connection per user, it can still map queues to users by which connection subscribes and which one sends. Removing that requires unauthenticated or per-queue connections, ideally over separate Tor circuits.
- **Fixed-size blocks** (SimpleX uses 16 KB) are trivial to add to Chatty and fully hide text-message length. Padmé suits attachments where fixed blocks would be wasteful.
- **Constant-rate cover traffic** (each client sends one fixed-size packet every T seconds, real or dummy, to a random or dummy queue) hides *when* and *how much* someone talks. The cost is bandwidth (e.g., one 16 KB packet/10 s ≈ 138 MB/day per client, which is my arithmetic) and up to T seconds of latency. This is the core idea behind Loopix loops and Vuvuzela noise.
- Running a real mixnet with one operator is pointless: every mix belongs to the same party. Routing Chatty over Nym is possible in principle but adds a heavy dependency.

### Gaps
- No current primary source on Briar's 2025–2026 maintenance status. Its known design (P2P over Tor, Bluetooth/Wi-Fi sync, no central server) comes from general knowledge and is not cited here.
- Did not verify whether SimpleX's 16 KB block applies to the *message* payload or only transport framing for all message types (the spec says transport blocks are fixed at 16,384 bytes).
- No quantitative source on Nym's latency in mixnet mode was fetched.

## Research systems: Vuvuzela, Pung, Stadium, Karaoke, Groove, XRD, Talek

### Takeaway
Academic metadata-private messaging systems give strong guarantees (differential privacy or cryptographic) against global adversaries using synchronized rounds, noise/cover traffic and either multiple non-colluding servers or PIR. The cost is tens of seconds to minutes of latency and heavy server work. All are research prototypes, not deployed products, and they need anonymity sets far larger than a friend group.

### Cited Findings
- **Vuvuzela** (van den Hooff, Lazar, Zaharia, Zeldovich, SOSP 2015): users exchange messages through dead drops via a chain of servers. It hides all observable variables and adds differentially private noise (cover traffic) to what remains, assuming at least one honest server. 68,000 msg/s for 1M users with **37 s end-to-end latency** on commodity servers. — [ACM DL](https://dl.acm.org/doi/10.1145/2815400.2815417); [MIT paper PDF](https://pdos.csail.mit.edu/papers/vuvuzela:sosp15.pdf); code: [github.com/vuvuzela/vuvuzela](https://github.com/vuvuzela/vuvuzela)
- **Pung** (Angel & Setty, OSDI 2016): hides content and metadata against a global adversary with **fully untrusted** servers. It is a key-value store where communicating users agree on labels. Retrieval uses computational **PIR**, and batch codes plus multi-retrieval let it handle 1000× more users than prior systems with similar threat models. — [USENIX OSDI '16](https://www.usenix.org/conference/osdi16/technical-sessions/presentation/angel); [paper](https://www.usenix.org/system/files/conference/osdi16/osdi16-angel.pdf). Pung's latency grows superlinearly with users because per-user server computation rises. — [XRD paper, NSDI 2020](https://www.usenix.org/system/files/nsdi20-paper-kwon.pdf)
- **Stadium** (SOSP 2017) and **Karaoke** (OSDI 2018): distributed mixnets with differential privacy that assume a fraction of servers are honest. Karaoke supports 16M users at 28 s latency (≈10× better than Stadium) and 6.8 s at 2M users. — [Karaoke OSDI '18](https://www.usenix.org/system/files/osdi18-lazar.pdf); [Talek paper](https://arxiv.org/pdf/2001.08250); [Stadium](https://www.researchgate.net/publication/320362584_Stadium_A_Distributed_Metadata-Private_Messaging_System)
- **XRD** (Kwon et al., NSDI 2020): mixnet with **cryptographic** (not DP) privacy. It supports 2M users with 228 s latency on 100 servers, which the authors report as 4× faster than Pung. — [XRD NSDI '20](https://www.usenix.org/system/files/nsdi20-paper-kwon.pdf)
- **Talek** (ACSAC 2020): private **group** messaging with hidden access patterns via PIR. It reaches 9,433 msg/s for 32,000 active users with 1.7 s end-to-end latency. — [Talek ACM](https://dl.acm.org/doi/fullHtml/10.1145/3427228.3427231); [arXiv](https://arxiv.org/pdf/2001.08250)
- **Groove** (Barman et al., OSDI 2022): "oblivious delegation" to an untrusted service provider, which adds multi-device support, offline recipients and lower client bandwidth/energy on top of Stadium/Karaoke-style guarantees. 32 s latency for 1M users with 50 contacts each, ~100 MB/month mobile bandwidth, +50 mW (+16%) battery on a Pixel 4. — [USENIX OSDI '22](https://www.usenix.org/conference/osdi22/presentation/barman); [paper](https://www.usenix.org/system/files/osdi22-barman.pdf)

### Inferences
- The shared pattern is: fixed rounds, every user sends a same-size message every round (real or dummy), and the servers either mix (with ≥1 honest non-colluding server) or use PIR. This yields latencies of seconds to minutes and requires many users for a meaningful anonymity set.
- For Chatty (one relay, one operator, ~5 users) the multi-server trust assumption is not met. PIR (Pung/Talek-style) is the only family that works with a *single* untrusted server. With few users, a trivial "download everything" PIR is cheap: each client fetches all mailboxes, or all new blobs since time t, and decrypts or trial-decrypts locally. That hides which mailbox is theirs.
- These are research prototypes. I found no evidence that any is maintained for production use in 2025–2026 (see Gaps).

### Gaps
- Did not confirm repository activity/maintenance dates for Vuvuzela, Pung, Stadium, Karaoke, XRD, Talek or Groove code; treat all as unmaintained research artifacts unless verified.
- Stadium's own latency numbers were not fetched directly (only the relative comparison from Karaoke).

## What is realistic for Chatty (small group, one relay)

### Takeaway
With one relay and a handful of friends, the achievable goal is to deny the relay *content, sizes, IP/location and name-based routing*, and to blur timing. Full unlinkability of "who talks to whom" is not achievable against the relay operator. The anonymity set is tiny, and anyone logged in at a given moment is a candidate, so cover traffic plus "fetch everything" is the only thing that meaningfully hides communication patterns.

### Cited Findings
- Fixed-size blocks are a deployed technique (SimpleX: 16,384-byte blocks) — [SMP spec](https://github.com/simplex-chat/simplexmq/blob/stable/protocol/simplex-messaging.md). Padmé offers ≤12% overhead with O(log log M) leakage for variable-sized content — [PoPETs 2019](https://petsymposium.org/popets/2019/popets-2019-0056.php)
- Per-queue/per-contact opaque identifiers with separate sender and recipient IDs are deployed in SimpleX — [SMP spec](https://github.com/simplex-chat/simplexmq/blob/stable/protocol/simplex-messaging.md)
- Sealed-sender-style anonymous sending is undermined by delivery receipts and repeated conversations (SDA in ~5 messages) — [Martiny et al. NDSS 2021](https://www.ndss-symposium.org/ndss-paper/improving-signals-sealed-sender/)
- Onion services hide network location (the basis of Cwtch/Ricochet/Briar) — [Cwtch handbook](https://docs.cwtch.im/security/intro); [Tor onion services ecosystem](https://onionservices.torproject.org/apps/messaging/)
- Cover traffic that is indistinguishable from real traffic is the mechanism mixnets rely on — [Nym docs: cover traffic](https://nym.com/docs/network/mixnet-mode/cover-traffic); [Loopix](https://www.usenix.org/conference/usenixsecurity17/technical-sessions/presentation/piotrowska)

### Inferences (per-technique: hides / does not hide / cost for Chatty)
1. **Pad ciphertexts to fixed buckets** (e.g., 1 KB/4 KB/16 KB, or Padmé for files).
   - Hides: message length, which distinguishes "ok" from a paragraph and fingerprints file types.
   - Does not hide: who, when, how many.
   - Cost: trivial code, modest bandwidth. **Do it.**
2. **Anonymous per-recipient (or per-pair) mailbox tokens instead of usernames.** Random 256-bit mailbox IDs agreed inside E2E sessions. Separate write-capability and read-capability IDs, as in SimpleX SID/RID. Rotate them periodically.
   - Hides: names from the relay's routing table and stored data, so a seized relay DB has no social graph by name.
   - Does not hide: the link between connection and mailbox if the same authenticated session writes and reads. Timing still links A's write to B's read.
   - Cost: moderate protocol change. Login-by-username must be decoupled from sending: either drop account login (as SimpleX does) or send over a separate unauthenticated connection. Groups can use a shared group mailbox, which removes the N-fold fan-out that currently reveals group size/membership to the relay.
3. **Sealed-sender envelope** (sender identity + signature inside the ciphertext, relay does not authenticate the sender).
   - Hides: the sender, only if the sending connection is not tied to identity.
   - Does not hide: much in a 5-person group, given timing correlation and Martiny-style SDAs. Remove automatic delivery receipts or make them go through the same padded/cover channel.
   - Cost: low. Needs some anti-spam measure, such as Signal's delivery-token idea or a group-shared MAC key.
4. **Run the relay as a Tor onion service** (clients connect with Tor, e.g. via `stem` or a SOCKS proxy in Python).
   - Hides: client IPs/locations from the relay and the host, and the relay's location. It also gives end-to-end-authenticated transport without a CA.
   - Does not hide: application-level identifiers, timing or sizes.
   - Cost: Tor dependency, latency of hundreds of ms to seconds, occasional reachability issues. Moderate effort, high value if the relay operator or hoster is not fully trusted. Use separate circuits (stream isolation) for sending versus receiving so the relay cannot link them by circuit.
5. **Batching/delays at the relay** (release messages at fixed epochs, e.g. every 30–60 s).
   - Hides: fine-grained timing from *network observers* and between the relay's own logs.
   - Does not hide: anything from a malicious relay, since it sees arrivals before batching. The delay is only effective against an honest-but-logging relay or external observers.
   - Better: **client-side constant-rate sending** (each client sends one padded packet every T seconds, real or dummy) plus **client-side fetch-all** (each client downloads every mailbox's new blobs, or a fixed-size batch, each epoch).
6. **Constant-rate cover traffic + fetch-all (a "poor man's PIR/Vuvuzela" for tiny groups).**
   - Hides: who talks to whom, when and how much from the relay, as long as all clients are online and follow the schedule. The relay sees only "every user sends one 16 KB blob every T and downloads everything."
   - Does not hide: who is online (presence), and total group activity if dummy rate adapts. Offline/online patterns still leak.
   - Cost: bandwidth (my estimate: ~138 MB/day/client at 16 KB per 10 s; ~23 MB/day at 16 KB per 60 s), added latency of up to T, battery if mobile. Feasible for a CLI among ~5 friends on desktops/servers.
- Overall recommendation (inference): do padding (1) now. Then do opaque mailbox IDs with a shared group mailbox (2), plus a sealed envelope without receipts (3). Offer an onion-service deployment (4) as an option. Treat constant-rate cover traffic with fetch-all (6) as an optional "paranoid mode." Skip mixnets and research systems as infeasible or unnecessary at this scale, but cite them to explain the threat model boundary: against a *malicious* single relay, only (6) meaningfully protects communication patterns, and nothing protects presence.

### Gaps
- No empirical source was found quantifying anonymity for very small anonymity sets (≈5 users) under these defences. The claims above are reasoning, not measured results.
- Specific Python libraries for Tor integration (e.g., `stem`, `txtorcon`) and their current maintenance status were not checked in this pass.
