# Connecting to your friends

Your Chatty connects straight to each friend's, over
[Tor](https://www.torproject.org). There is no server in between, so nobody
but the friend you write to sees who you write to, and nobody, friends
included, learns your IP address. Nothing is opened on your router.

You can only chat while both of you have Chatty open.

## Your address

The first run gets Tor if you have none (from torproject.org, 24 to 34 MB,
checked against a fingerprint built into Chatty; `CHATTY_TOR` picks another
`tor`). It then makes your own `.onion` address, your *inbox*, and an invite
code with it, which starts with `chatty2.`. You and your friend add each
other's code.

- `chatty direct` shows your address, and `chatty direct on` makes one if you
  have none, and shows your invite code.
- After you start Chatty it can take a few minutes before you see who's
  online, because Tor has to connect first.
- Anyone who has your invite code can tell whether you're online, though
  only your contacts get in. If someone else tries, Chatty tells you. If it's
  a friend, call them, compare safety numbers, and let them in with
  `/accept bob`.
- To be reachable by nobody, [appear offline](using-chatty.md#appearing-offline).
- The keys of your address stay in `~/.chatty/inbox/`. Each
  [profile](using-chatty.md#separate-profiles) has an address, and a Tor, of its own.

If Tor stops while you chat, Chatty starts it again by itself. It doesn't
use a `tor` older than 0.4.9.14, which is no longer safe: `chatty direct on`
then offers to get Chatty's own, and your address stays the same.

## If you used a relay before

Until 0.5, a group could chat through a *relay* that one of them ran. It was
faster, but it saw who writes to whom and when, and an ordinary one gave its
host's IP address away. Chatty has no relays any more.

1. Everyone in the group installs the newest Chatty.
2. Open it. It gets Tor and makes your new invite code.
3. Send that code to every friend, and add theirs, with `/add CODE` in the
   chat or `chatty add CODE`. Your contacts and safety numbers stay the same.

Until a friend has upgraded, you can't chat with them. The old relay's files,
in `~/.chatty/relay/`, are no longer used, and you can delete that folder. If you
forwarded a port to this computer in your router's settings, remove that too.

## Where Tor is blocked: bridges

A bridge is a way into Tor that isn't on any public list, and most make the
connection look like something else. Get some from
[bridges.torproject.org](https://bridges.torproject.org) and put them, one on
each line, in a file named `bridges.txt` in your Chatty folder (`~/.chatty`;
make the folder if you haven't run Chatty yet):

```
obfs4 192.0.2.1:443 0123456789ABCDEF0123456789ABCDEF01234567 cert=... iat-mode=0
```

A line that says only `snowflake`, `obfs4` or `meek` uses the public bridges
that come with Chatty's own Tor. Then start Chatty again. It copies them into
your signed store, where no other program can change them unnoticed, and from
then on Tor connects only through them. If they don't work, Chatty says so after
three minutes.

After that, changes to `bridges.txt` count for nothing: use the command.

```sh
chatty bridges             # show them
chatty bridges set FILE    # use the ones in this file instead
chatty bridges off         # reach Tor without bridges
```

A new [profile](using-chatty.md#separate-profiles) starts with the bridges of the
one you had, if you give that one's passphrase as Chatty asks. After that, each has
its own list: `chatty --profile work bridges`.

The first time Chatty gets its own Tor there is none to get it through: whoever
watches your network sees that you visit torproject.org. If that is a problem,
bring the Tor Expert Bundle on a USB stick, unpack it, and set `CHATTY_TOR` to the
`tor` program in it. Later versions of Tor come through the Tor you have, and
through your bridges. If that doesn't work, Chatty asks before it goes there
any other way.
