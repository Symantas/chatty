# Connecting to your friends

There are four ways to reach each other. In all of them, only you and your
friend can read your messages, and you can only chat while both of you are
online. They differ in what others can see, and in speed:

| | Who can see who you write to | Who learns your IP address |
|---|---|---|
| [Without a relay](#without-a-relay) (the default) | only the friend you write to | nobody |
| [Through a relay](#running-the-relay) that one of you runs (the fastest) | the relay | the relay |
| [Through a relay, over Tor](#hiding-your-ip-address-with-tor) | the relay | nobody |
| [Through an onion relay](#a-relay-with-no-address-an-onion-service), over Tor | the relay | nobody |

Whoever runs an ordinary relay at home also gives their own address away: it
is in the invite code they send. An onion relay has none to give.

Your whole group either shares one relay or uses none. With an ordinary
relay, each of you decides whether to reach it over Tor.

## Without a relay

A relay can't read your messages, but it sees who writes to whom, and when.
In relay-free mode there isn't one: you and your friends connect straight
to each other, over [Tor](https://www.torproject.org). This is what *Connect
privately* turns on in the first run. If you came from a relay, each of you
runs:

```sh
chatty direct on
```

If you have no Tor, Chatty offers to get it (from torproject.org, 24 to
34 MB, checked against a fingerprint built into Chatty; `CHATTY_TOR` picks
another `tor`). It then makes your own `.onion` address, your *inbox*, and
prints a new invite code that starts with `chatty2.`. Send it to every
friend, also those who have you already. They add it with `chatty add CODE`,
and you add theirs. Then everyone runs `chatty` as before. Nothing is opened
on your router, and nobody learns your IP address.

After you start Chatty it can take a few minutes before you see who's
online, because Tor has to connect first.

- Everyone in the group has to switch. Chatty never falls back to a relay
  for a friend who hasn't, because that relay would see what you wanted to
  hide.
- Anyone who has your invite code can tell whether you're online, though
  only your contacts get in.

`chatty direct` shows whether it's on, and `chatty direct off` goes back to
your relay. Your inbox's keys stay in `~/.chatty/inbox/`, so the address is
the same if you turn it on again.

If Tor stops while you chat, Chatty starts it again by itself. It doesn't
use a `tor` older than 0.4.9.14, which is no longer safe: `chatty direct on`
then offers to get Chatty's own (if relay-free mode is on already, run
`chatty direct off` first; your address stays the same).

### Where Tor is blocked: bridges

A bridge is a way into Tor that isn't on any public list, and most make the
connection look like something else. Get some from
[bridges.torproject.org](https://bridges.torproject.org) and put them, one on
each line, in a file named `bridges.txt` in your Chatty folder (`~/.chatty`;
make the folder if you haven't run Chatty yet):

```
obfs4 192.0.2.1:443 0123456789ABCDEF0123456789ABCDEF01234567 cert=... iat-mode=0
```

A line that says only `snowflake`, `obfs4` or `meek` uses the public bridges
that come with Chatty's own Tor. Then start Chatty again. From then on the Tor
that Chatty starts (for relay-free mode, or an onion relay of yours) connects
only through them, and never without them while the file is there. If they
don't work, Chatty says so after three minutes. For a Tor you run yourself
(`chatty tor on`), set the bridges there instead.

Getting Chatty's own Tor doesn't go through bridges: whoever watches your
network sees that you visit torproject.org. If that is a problem, bring the
Tor Expert Bundle on a USB stick, unpack it, and set `CHATTY_TOR` to the `tor`
program in it. With bridges set, Chatty never replaces its Tor without asking.

## Running the relay

One of you runs the relay, and the others add that person's invite code.

`chatty host` makes your computer the relay: it finds your address, opens
the port on your router, and puts the relay in your invite code. From then
on `chatty` starts the relay when you open the chat and stops it when you
leave, so your friends can only reach it while your chat is open. When a
friend connects with your invite code, Chatty tells you. Call them, compare
safety numbers, and let them in with `/accept bob`.

If you chatted without a relay before, each of you also runs `chatty direct
off`.

For a relay that's always up, on a server say, use `chatty serve`. It runs
without the chat and forgets your private key once it has started. A
standalone relay can't ask you to let friends in, so each friend sends you
their invite code and you add it with `chatty add CODE`.

### Your address and your router

Chatty uses UPnP to find your public address and open port 7878 on your
router. The port is closed again when the relay stops. If Chatty is killed
before it can do that, the opening ends by itself within 15 minutes, except
on a router that only opens ports for good: there it stays until your relay
has run and stopped once more, or you remove it in the router's settings.
It is listed there as `TCP 7878`, without Chatty's name. Chatty double-checks the address over HTTPS with api.ipify.org or, if that doesn't
answer, ipv4.icanhazip.com, and asks you before it replaces a saved address
with one it couldn't check. If your router doesn't do UPnP, Chatty tells
you to forward TCP port 7878 to this computer yourself. On Windows, allow
`chatty.exe` through the firewall when asked, or friends can't connect.

### The relay's certificate

The relay uses TLS 1.3 with its own certificate, kept in
`~/.chatty/relay/`. Friends' Chatty pins its fingerprint from your invite
code, the way SSH pins a host key. The certificate says neither where your
relay is nor when it was made, and an onion address gets one of its own.

If you moved your relay to an onion address with Chatty 0.4.2 or older, it
needs a new certificate, and Chatty says so when it starts: run
`chatty host --onion` once more (or `chatty serve --onion` with the relay's
`--dir`), and send your friends the new invite code. All other relays keep
the certificate they have.

If the relay's certificate ever changes (say you lost `~/.chatty/relay/`),
friends' Chatty will refuse it until they run the `chatty relay ...` line
that `serve` prints, or add a new invite code.

### Options

Useful `chatty serve` options:

- `--name relay.example.org` to use a domain name instead of your IP
  (`--name 127.0.0.1` to try Chatty on one computer)
- `--port N` and `--host ADDRESS` to choose where it listens
- `--members members.json` to admit a fixed list of people instead of your
  contacts, so the relay machine doesn't need your identity
- `--tls-cert` and `--tls-key` to use a certificate from a CA such as
  Let's Encrypt
- `--dir` to keep the relay's files somewhere else

## Hiding your IP address with Tor

The relay sees the IP address you connect from. To hide it, install
[Tor](https://www.torproject.org) (on Linux, the `tor` package; or keep Tor
Browser open) and run:

```sh
chatty tor on                         # the tor service, on 127.0.0.1:9050
chatty tor on --socks 127.0.0.1:9150  # Tor Browser
```

From then on Chatty reaches the relay only through Tor, and the relay sees
a Tor exit instead of you. It's never a direct connection: if Tor isn't
running, Chatty doesn't connect at all. The relay's name is handed to Tor,
not looked up on your network, and each connection gets its own Tor
circuit. The setting is kept in your signed `store.json`, so nobody can
turn it off by editing a file. `chatty tor` shows whether it's on and
whether Tor answers; `chatty tor off` turns it off.

Tor hides your address, not what the relay sees inside Chatty: it still
knows your username, who you write to and when. Relays with a `.onion`
address can only be reached with Tor on.

## A relay with no address: an onion service

If you host the relay, your invite code normally carries your home IP
address. To keep it out, run the relay as a Tor onion service:

```sh
chatty host --onion
```

Your relay then has a `.onion` address instead of an IP address, and
nothing is opened on your router. Chatty runs a Tor of its own for it (Tor
must be installed; it needs no administrator rights and leaves your
system's Tor alone), and keeps its keys in `~/.chatty/relay/onion/`, so
the address stays the same. Friends need Tor on (`chatty tor on`) to reach
it, and it takes a minute after you start Chatty before they can.
`chatty serve --onion` does the same for a relay that runs on its own.
