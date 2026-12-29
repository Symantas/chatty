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
code with it, which starts with `chatty3.`. You and your friend add each
other's code: until both of you have, neither can find the other's inbox. The
code is signed with your key, so nobody can put another address into it, and
the safety number you compare vouches for the address too.

- `chatty direct` shows your address, and `chatty direct on` makes one if you
  have none, and shows your invite code.
- After you start Chatty it can take a few minutes before you see who's
  online, because Tor has to connect first.
- Only friends whose code you added can find your inbox. Someone else who has
  your code can't connect to it, or even try to
  ([what they do see](#what-others-can-still-see)).
- When you add or remove a friend while you chat, Tor starts again, so that it
  counts at once. Your other friends go offline for a minute or so.
- To be reachable by nobody, [appear offline](using-chatty.md#appearing-offline).
- The keys of your address stay in `~/.chatty/inbox/`. Each
  [profile](using-chatty.md#separate-profiles) has an address, and a Tor, of its own.

If Tor stops while you chat, Chatty starts it again by itself. It doesn't
use a `tor` older than 0.4.9.14, which is no longer safe: `chatty direct on`
then offers to get Chatty's own, and your address stays the same.

## What others can still see

Your address is public to those who have your invite code, and stays the same
when you remove a friend. So a stranger who got your code, and a friend you
removed, can still ask Tor's network about it:

- They see **that your address is in use**: that you had Chatty open within
  about the last three hours. If they keep asking, they see when it starts, and
  that it stops some hours after you leave. So they learn roughly when you are
  online, though not where, or with whom.
- They can't see how to reach your inbox, connect to it, or see who your
  friends are or how many (Tor hides the number, up to the next 16). A friend
  you remove while you chat is cut off at once, and what they knew of the way
  to your inbox stops working when Tor starts again, which takes a few seconds.
  (Their Chatty may go on showing you as online for a minute or two.)

To hide from them too, [appear offline](using-chatty.md#appearing-offline), or take a
new address: quit Chatty, delete the folder `inbox` in your Chatty folder, run
`chatty direct on`, and send the new code to the friends you keep. Whoever has
only the old code learns nothing from then on.

## Coming from 0.6 or older

Your key, contacts, groups and safety numbers stay. But 0.7 needs new codes:

1. You and your friends install the newest Chatty.
2. Each of you sends the others their new code, which starts with `chatty3.`:
   the plus button in the window, `/invite` in a terminal's chat, or `chatty invite`.
3. Add theirs in the same place, or with `/add CODE`. If your friend's key is still the same, there is
   nothing to compare again.

Until both of you have done this, you can't see each other. Chatty names the
friends whose new code is missing each time you start it.

## If you used a relay before

Until 0.5, a group could chat through a *relay* that one of them ran. It was
faster, but it saw who writes to whom and when, and an ordinary one gave its
host's IP address away. Chatty has no relays any more.

1. Everyone in the group installs the newest Chatty.
2. Open it. It gets Tor and makes your new invite code.
3. Send that code to every friend, and add theirs: with the plus button in the window,
   `/add CODE` in a terminal's chat, or `chatty add CODE`. Your contacts and safety numbers stay the same.

Until a friend has upgraded, you can't chat with them. The old relay's files,
in `~/.chatty/relay/`, are no longer used, and you can delete that folder. If you
forwarded a port to this computer in your router's settings, remove that too.

## Where Tor is blocked: bridges

A bridge is a way into Tor that isn't on any public list, and most make the
connection look like something else. Get some from
[bridges.torproject.org](https://bridges.torproject.org). In the window, paste them in
Settings, under Bridges: they count from the next start.

Without the window, or before Chatty first runs, put them, one on each line, in a file named `bridges.txt` in your Chatty folder (`~/.chatty`;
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
