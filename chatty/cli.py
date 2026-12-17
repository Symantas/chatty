"""Command-line interface: ``chatty <command>``. Run ``chatty --help`` for usage."""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import getpass
import ipaddress
import json
import logging
import os
import ssl
import sys
import threading
import time
from collections.abc import Awaitable, Iterator, Mapping
from pathlib import Path
from typing import Callable

from . import hosting
from .app import ChatApp
from .chats import Conversation, DirectChat, GroupChat
from .client import ChattyClient, ClientError, ClientListener, LoginError, PinMismatch
from .crypto import CryptoError, PublicIdentity
from .files import MAX_FILE_SIZE, FileError, FileInbox, OutgoingFile, file_saved, human_size
from .hardening import harden_process
from .invite import Invite, InviteError
from .keystore import KeyStore, KeyStoreError, Relay
from .protocol import SERVER_NAME, USERNAME, ProtocolError
from .screen import YES_OR_NO, Line, PlainScreen, RichScreen, Screen, chat_key, notice
from .server import RelayServer
from .tls import CERT_FILE, certificate_fingerprint, ensure_certificate, format_fingerprint, parse_fingerprint

DEFAULT_PORT = 7878
log = logging.getLogger("chatty.cli")
MIN_PASSPHRASE = 8


class CliError(Exception):
    """A user-facing error: printed without a traceback."""


# --- helpers ------------------------------------------------------------------

def default_home() -> Path:
    return Path(os.environ.get("CHATTY_HOME") or Path.home() / ".chatty")


def ask_passphrase(*, confirm: bool = False) -> bytes:
    """Every command that handles secrets starts here, so harden the process first."""
    harden_process()
    try:
        passphrase = read_secret("Passphrase: ")
        if confirm:
            if len(passphrase) < MIN_PASSPHRASE:
                raise CliError(f"use a passphrase of at least {MIN_PASSPHRASE} characters")
            if read_secret("Repeat passphrase: ") != passphrase:
                raise CliError("passphrases do not match")
    except EOFError:
        raise CliError("stopped: no passphrase") from None
    return passphrase.encode()


def read_secret(prompt: str, *, platform: str = sys.platform) -> str:
    """Read a passphrase without showing it, where the terminal allows.

    On Windows getpass reads the console even when input comes from a pipe (a
    script, Git Bash's terminal), and waits there for keys that never come.
    Then read the pipe, as getpass does elsewhere when there is no terminal.
    (A replaced ``sys.stdin`` getpass reads itself.)
    """
    if platform == "win32" and sys.stdin is sys.__stdin__ and not sys.stdin.isatty():
        return getpass.fallback_getpass(prompt)
    return getpass.getpass(prompt)


def unlock(store: KeyStore, *, quiet: bool = False):
    """Ask for the passphrase; needed before anything in the store is trusted.

    ``quiet`` skips the rollback warning, for everyday commands that change
    or list a little: setup and the commands that show your contact list,
    identity or chat say it, and that is enough to stay informed.
    """
    identity = store.unlock(ask_passphrase())
    if not quiet:
        warn_if_unanchored(store)
    return identity


def warn_if_unanchored(store: KeyStore) -> None:
    if not store.rollback_protected:
        print(
            "warning: rollback protection is off (no OS keyring found). An old copy of "
            f"store.json put back into {store.home} would not be noticed. It turns on by itself "
            "where one runs (on Linux: GNOME Keyring or KWallet, as on most desktops).",
            file=sys.stderr,
        )


def ask(prompt: str) -> str:
    try:
        return input(prompt).strip()
    except EOFError:
        raise CliError("stopped: no answer") from None


def confirm(question: str) -> bool:
    return ask(f"{question} [y/N] ").lower() in ("y", "yes")


def confirm_safety_number(name: str, key: PublicIdentity, yes: bool) -> None:
    print(f"safety number of {name}: {key.fingerprint}")
    if not yes and not confirm(f"Have you compared this safety number with {name} in person or on a call?"):
        raise CliError("contact not added")


def describe_relay(relay: Relay) -> str:
    if relay.fingerprint is None:
        return f"{relay} (certificate checked by your system's certificate authorities)"
    return f"{relay} (certificate {format_fingerprint(relay.fingerprint)})"


def relay_command(relay: Relay) -> str:
    """The command that saves ``relay``, for people to copy."""
    pin = f" --fingerprint {format_fingerprint(relay.fingerprint)}" if relay.fingerprint else ""
    return f"chatty relay {relay.host} --port {relay.port}{pin}"


def load_members(path: Path) -> dict[str, PublicIdentity]:
    """Read a relay allowlist: a JSON object of ``{"username": "<hex public key>"}``."""
    try:
        data = json.loads(Path(path).read_text())
    except (OSError, ValueError) as exc:
        raise CliError(f"cannot read members file: {exc}") from exc
    if not isinstance(data, dict):
        raise CliError("members file must be a JSON object of username -> public key")
    members = {}
    for name, key in data.items():
        try:
            USERNAME.validate("username", name)
            members[name] = PublicIdentity.from_hex(key)
        except (ProtocolError, CryptoError) as exc:
            raise CliError(f"members file: bad entry {name!r}: {exc}") from exc
    return members


def relay_name(text: str) -> str:
    """argparse type for a relay's name: a hostname or IP address, lowercased."""
    name = text.lower()
    try:
        SERVER_NAME.validate("name", name)
    except ProtocolError as exc:
        raise argparse.ArgumentTypeError(f"{text!r} is not a hostname or IP address") from exc
    return name


def port_number(text: str) -> int:
    """argparse type for a TCP port a relay listens on."""
    try:
        port = int(text)
    except ValueError:
        port = -1
    if not 0 < port < 65536:
        raise argparse.ArgumentTypeError(f"{text!r} is not a port number (1-65535)")
    return port


def megabytes(text: str) -> int:
    """argparse type for a size in MB."""
    if not text.isdigit() or int(text) < 1:
        raise argparse.ArgumentTypeError(f"{text!r} is not a number of MB (1 or more)")
    return int(text)


def listen_port(text: str) -> int:
    """argparse type for the port a relay listens on; 0 picks a free one."""
    return 0 if text == "0" else port_number(text)


def fingerprint_arg(text: str) -> bytes:
    try:
        return parse_fingerprint(text)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from exc


def server_tls(cert: str | None, key: str | None) -> ssl.SSLContext | None:
    if not cert and not key:
        return None
    if not (cert and key):
        raise CliError("--tls-cert and --tls-key must be given together")
    context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    harden_process()  # the relay's private key is a secret too
    context.load_cert_chain(cert, key)
    return context


# --- commands -----------------------------------------------------------------

def cmd_setup(args, store: KeyStore) -> None:
    if store.exists():
        raise CliError(f"you are already set up in {store.home}. Start chatting with: chatty")
    print("Welcome to Chatty! Three questions and you are ready.\n")
    print("1/3  Your username: the name your friends see.")
    username = ask_username()
    print("\n2/3  Your passphrase: at least 8 characters. It locks your keys on this computer,")
    print("     and Chatty asks for it each time you start. Nobody can recover it for you.")
    identity = store.create(username, ask_passphrase(confirm=True))
    warn_if_unanchored(store)
    print(f"Created your identity in {store.home}.\n")
    print("3/3  Your relay: the small server you and your friends chat through. It passes")
    print("     along messages it cannot read. One of you runs it; the others get there")
    print("     with that friend's invite code.")
    hosting_here = choose_relay(store)
    code = Invite(username, identity.public, store.relay()).encode()
    print("\nAll set. This is your invite code (it is not secret):")
    print(code)
    print(f"Your safety number, to compare with friends on a call: {identity.public.fingerprint}")
    if store.relay() is None:
        print("To chat you need a relay: add the invite of a friend who runs one ('chatty add <code>'), "
              "or run one on this computer ('chatty host').")
        return
    if hosting_here:
        print("Send your invite code to your friends. Chatty runs your relay while it is open, and when a "
              "friend connects, the chat asks you to let them in. (For a relay that runs on its own, use "
              "'chatty serve'.)")
    else:
        print("When you connect, the friend who runs the relay is asked to let you in.")
    if not interactive():
        print("Start chatting with: chatty")
        return
    print()
    cmd_chat(build_parser().parse_args(["chat"]), store, identity)  # unlocked already: no second passphrase


def choose_relay(store: KeyStore) -> bool:
    """Get a relay: from a friend's invite (adding that friend), or by running one here.
    Returns whether this computer is now the relay. ``store`` must be unlocked."""
    invite = ask_invite()
    if invite is not None:
        try:
            verify_invite(invite, yes=False)
            add_invited(store, invite, ask=True)
        except (CliError, KeyStoreError) as exc:
            print(f"{exc}. You can add them later with: chatty add <code>")
    if store.relay() is not None or not ask_to_host():
        return False
    try:
        host_relay(store, DEFAULT_PORT)
    except CliError as exc:  # your identity is made: finish, and say how to go on
        print(f"{exc}. Or try again later: chatty host")
        return False
    return True


def interactive() -> bool:
    """A person at a terminal, who can answer questions as they come."""
    return sys.stdin.isatty() and sys.stdout.isatty()


def confirm_default_yes(question: str) -> bool:
    try:
        return ask(f"{question} [Y/n] ").lower() in ("", "y", "yes")
    except CliError:  # input ended
        print()
        return False


def ask_to_host() -> bool:
    print("\nNo invite code? Then you can be the one who runs the relay, on this computer.")
    print("Friends can chat while it runs (while Chatty is open here).")
    try:
        return confirm("Will you run the relay on this computer? (Chatty finds your address and sets it up)")
    except CliError:  # input ended: finish without one
        print()
        return False


def host_relay(store: KeyStore, port: int, find: Callable[..., hosting.Address] | None = None,
               directory: Path | None = None) -> Relay:
    """Make this computer the relay: find its public address (opening the port
    on the router if it lets us), make the relay's certificate, and save the
    relay, so that your invite carries it. ``store`` must be unlocked."""
    print("Looking for your address: asking your router (UPnP), then a 'what is my IP' service...")
    address = (find or hosting.find_address)(port)
    show_address(address, port)
    if address.public is None:
        raise CliError("could not find this computer's address. Give it yourself: chatty serve --name ADDRESS")
    harden_process()  # before the relay's private key is made
    if directory is None:
        store.home.mkdir(mode=0o700, parents=True, exist_ok=True)
        os.chmod(store.home, 0o700)
    cert, _ = ensure_certificate(directory or store.home / "relay", address.public)
    relay = Relay(address.public, port, certificate_fingerprint(cert))
    store.set_relay(relay)
    print(f"Your relay: {describe_relay(relay)}. Your invite code now includes it.")
    return relay


def show_address(address: hosting.Address, port: int) -> None:
    if address.forwarded:
        print(f"Your router now forwards port {port} to this computer ({address.local}).")
    for note in address.notes:
        print(note)
    if address.public:
        print(f"Friends reach you at {address.public}, port {port}.")


def own_relay(store: KeyStore, directory: Path) -> Relay | None:
    """Your saved relay, if it is the relay on this computer (its certificate is the one in ``directory``)."""
    relay, cert = store.relay(), directory / CERT_FILE
    if relay is None or relay.fingerprint is None or not cert.exists():
        return None
    return relay if relay.fingerprint == certificate_fingerprint(cert) else None


def cmd_host(args, store: KeyStore) -> None:
    identity = unlock(store)
    before = store.relay()
    relay = host_relay(store, args.port)
    if before is not None and before != relay:
        print(f"It replaces your relay before, {describe_relay(before)}: friends who chat there "
              f"need your new invite, or: {relay_command(relay)}")
    print("Your invite, with this relay (send it to friends, then compare safety numbers):")
    print(Invite(store.username, identity.public, store.relay()).encode())
    print("Now run 'chatty': it runs your relay while it is open, and you chat in it. "
          "(Or 'chatty serve' for a relay that runs on its own.)")


def ask_invite() -> Invite | None:
    try:
        while code := ask("If a friend sent you an invite code, paste it here (or just press Enter): "):
            try:
                return Invite.decode(code)
            except InviteError as exc:
                print(f"{exc}. Try again.")
    except CliError:  # input ended: your identity exists, so finish as if no code was given
        print()
    return None


def ask_username() -> str:
    while True:
        typed = ask("Pick a username (1-32 of a-z, 0-9, _): ")
        try:
            return username_from(typed)
        except CliError as exc:
            print(f"{exc}.")


def username_from(typed: str) -> str:
    """Your username as you typed it at setup, in lowercase (and you are told so).

    Only ASCII capitals are lowered: ``str.lower`` turns a few other
    characters (the Kelvin sign) into a-z letters, a name you did not type.
    """
    name = typed.lower() if typed.isascii() else typed
    try:
        USERNAME.validate("username", name)
    except ProtocolError:
        raise CliError(f"{typed!r} does not work as a username. Use 1 to 32 letters a-z, digits 0-9 and _ "
                       f"(no spaces, no accented letters)") from None
    if name != typed:
        print(f"Usernames are lowercase: using {name}")
    return name


def cmd_invite(args, store: KeyStore) -> None:
    identity = unlock(store)  # the key you really hold, not what a file claims
    print(Invite(store.username, identity.public, store.relay()).encode())
    print(f"Send this line to your friends: they add you with 'chatty add <code>'. It is not secret. "
          f"Then compare your safety number, {identity.public.fingerprint}, on a call or in person.")


def cmd_add(args, store: KeyStore) -> None:
    try:
        invite = Invite.decode(args.code)
    except InviteError as exc:
        raise CliError(str(exc)) from exc
    verify_invite(invite, args.yes)
    unlock(store, quiet=True)
    add_invited(store, invite, ask=not args.yes)


def verify_invite(invite: Invite, yes: bool) -> None:
    if invite.relay:
        print(f"{invite.username} chats on relay {describe_relay(invite.relay)}")
    confirm_safety_number(invite.username, invite.key, yes)


def add_invited(store: KeyStore, invite: Invite, *, ask: bool) -> None:
    """Add a verified invite's contact, and learn its relay if you have none."""
    store.add_contact(invite.username, invite.key)
    print(f"Added {invite.username}.")
    relay, current = invite.relay, store.relay()
    if relay is None or relay == current:
        return
    if current is not None:
        print(f"Your relay is {describe_relay(current)}.")
        if not (ask and confirm(f"Switch to {invite.username}'s relay, {describe_relay(relay)}?")):
            print(f"Kept your relay. To switch later: {relay_command(relay)}")
            return
    store.set_relay(relay)
    print(f"Your relay is now {describe_relay(relay)}.")


def cmd_relay(args, store: KeyStore) -> None:
    unlock(store, quiet=True)
    if args.host is None:
        relay = store.relay()
        if relay is None:
            print("No relay saved yet. Add a friend's invite with 'chatty add <code>', "
                  "or set one with 'chatty relay HOST'.")
        else:
            print(f"relay: {describe_relay(relay)}")
        return
    relay = Relay(args.host, args.port, args.fingerprint)
    store.set_relay(relay)
    print(f"Your relay is now {describe_relay(relay)}.")


def cmd_remove_contact(args, store: KeyStore) -> None:
    unlock(store)
    store.remove_contact(args.name)
    print(f"Removed {args.name}.")


def cmd_contacts(args, store: KeyStore) -> None:
    unlock(store)
    contacts = store.contacts()
    if not contacts:
        print("No contacts yet. Add a friend from their invite code: chatty add <code>")
    for name, key in contacts.items():
        print(f"{name:<16} {key.fingerprint}")


def cmd_reanchor(args, store: KeyStore) -> None:
    print(f"This makes Chatty trust the store.json now in {store.home} as your newest")
    print("contact list, for example after you restored it from a backup yourself.")
    print("If you did not restore it, someone may have put back an old copy: say no.")
    if not confirm("Trust the contacts and groups in this file?"):
        raise CliError("nothing changed")
    store.reanchor(ask_passphrase())
    warn_if_unanchored(store)
    contacts = ", ".join(store.contacts()) or "none"
    print(f"store.json is trusted again. Contacts: {contacts}. Check them with: chatty contacts")


def cmd_group_create(args, store: KeyStore) -> None:
    unlock(store, quiet=True)
    store.create_group(args.name, args.members)
    print(f"Created group {args.name}.")


def cmd_group_add(args, store: KeyStore) -> None:
    unlock(store, quiet=True)
    store.add_group_member(args.name, args.member)
    print(f"Added {args.member} to {args.name}.")


def cmd_groups(args, store: KeyStore) -> None:
    unlock(store, quiet=True)
    groups = store.groups()
    if not groups:
        print("No groups yet. Create one with: chatty group create <name> <members...>")
    for name, members in groups.items():
        print(f"{name}: {', '.join(members)}")


def cmd_serve(args, store: KeyStore) -> None:
    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO,
                        format="%(asctime)s %(message)s")
    members, operator = relay_members(args, store)
    address = None
    if args.name is None:
        address = serve_here(args, operator)
    args.port = DEFAULT_PORT if args.port is None else args.port
    tls, fingerprint = relay_tls(args, store)
    try:
        asyncio.run(_serve(args, members, tls, fingerprint, operator, address))
    except KeyboardInterrupt:
        print("\nRelay stopped.")


def serve_here(args, operator: KeyStore | None) -> hosting.Address | None:
    """Without ``--name``: serve as your saved relay on this computer, or set one up now.

    Each time, the router is asked again to forward the port (routers forget
    that when they restart), and a changed public address is saved and told.
    Returns what was found, for renewing the port forwarding.
    """
    if operator is None or args.tls_cert:
        raise CliError("give the address friends connect to with --name (only your own relay, "
                       "with its own certificate, is found by itself)")
    relay = own_relay(operator, args.dir or operator.home / "relay")
    if relay is None:
        relay = host_relay(operator, args.port or DEFAULT_PORT, directory=args.dir)
        args.name, args.port = relay.host, relay.port
        return None
    args.port = args.port or relay.port
    args.name, address = recheck_address(operator, relay, args.port)
    return address


def found_by_itself(relay: Relay) -> bool:
    """Whether ``relay``'s address is one 'chatty host' found (an IP address on the
    network), not a name given with 'chatty serve --name' (a domain, or this computer)."""
    try:
        return not ipaddress.ip_address(relay.host).is_loopback
    except ValueError:
        return False


def recheck_address(store: KeyStore, relay: Relay, port: int) -> tuple[str, hosting.Address]:
    """Open the port on the router again (routers forget), and follow a changed
    public address. Returns the relay's name now, and what was found."""
    print("Checking your address: asking your router (UPnP), then a 'what is my IP' service...")
    address = hosting.find_address(port)
    show_address(address, port)
    if address.public and address.public != relay.host and address.public != address.local:
        moved = Relay(address.public, port, relay.fingerprint)
        store.set_relay(moved)
        print(f"Your public address changed from {relay.host} to {address.public}. Friends must set it: "
              f"{relay_command(moved)}")
        return address.public, address
    return relay.host, address


def relay_members(args, store: KeyStore) -> tuple[Mapping[str, PublicIdentity], KeyStore | None]:
    """Who may log in, and the operator's unlocked store if that decides it."""
    if args.members:
        return load_members(args.members), None
    if not store.exists():
        raise CliError(
            f"no Chatty identity in {store.home}, so there is no contact list to admit. Run "
            "'chatty setup' first (then you and your contacts may use the relay), or pass "
            "--members FILE"
        )
    unlock(store)
    return LiveMembers(store), store


def relay_tls(args, store: KeyStore) -> tuple[ssl.SSLContext, bytes | None]:
    """The relay's TLS context, and the fingerprint friends pin (None: nothing to pin)."""
    if args.tls_cert or args.tls_key:
        return server_tls(args.tls_cert, args.tls_key), None  # checked by certificate authorities
    harden_process()  # before the relay's private key is made or read
    if args.dir is None:
        store.home.mkdir(mode=0o700, parents=True, exist_ok=True)
        os.chmod(store.home, 0o700)
    cert, key = ensure_certificate(args.dir or store.home / "relay", args.name)
    return server_tls(str(cert), str(key)), certificate_fingerprint(cert)


async def _serve(args, members, tls, fingerprint: bytes | None, operator: KeyStore | None,
                 address: hosting.Address | None = None) -> None:
    server = RelayServer(name=args.name, members=members)
    await server.start(args.host, args.port, ssl=tls)
    renewing = None
    if address is not None and address.lease:  # the router forgets the forwarding after a while
        renewing = asyncio.create_task(keep_forwarding(address, args.port))
    if isinstance(members, LiveMembers):
        access = "for you and your contacts (checked at every login, so 'chatty add' takes effect at once)"
    else:
        access = f"for {len(members)} members from {args.members}"
    print(f"Chatty relay {args.name} on {args.host}:{server.port}, TLS, {access}")
    announce(Relay(args.name, server.port, fingerprint), operator)
    if operator is not None:
        operator.drop_private_key()  # from now on the relay only checks the contact list
    try:
        await server.serve_forever()
    finally:
        if renewing:
            renewing.cancel()
        await server.stop()


async def keep_forwarding(address: hosting.Address, port: int) -> None:
    """Ask the router again, before the port forwarding it made runs out."""
    while True:
        await asyncio.sleep(address.lease / 2)
        try:
            await asyncio.to_thread(address.gateway.forward, port, address.local)
        except hosting.UpnpError as exc:
            log.warning("could not renew the port forwarding on your router: %s", exc)


def announce(relay: Relay, operator: KeyStore | None) -> None:
    """Tell the operator how friends use this relay; make it theirs if they have none."""
    if relay.fingerprint is not None:
        print(f"Certificate fingerprint: {format_fingerprint(relay.fingerprint)}")
    print(f"Friends can set this relay with: {relay_command(relay)}")
    if operator is None:
        return
    current = operator.relay()
    if current is None:
        operator.set_relay(relay)
        print("Saved as your relay: 'chatty' chats on it and 'chatty invite' includes it.")
    elif current != relay:
        print(f"Your own relay stays {describe_relay(current)}; to change it: {relay_command(relay)}")
    print("Your invite, with this relay (send it to friends, then compare safety numbers):")
    print(Invite(operator.username, operator.public_key, relay).encode())


def cmd_chat(args, store: KeyStore, identity=None) -> None:
    """Chat; ``identity`` is given when the store is unlocked already (right after setup)."""
    if identity is None:
        identity = unlock(store)
    if args.host is None and store.relay() is None and interactive():
        print("You have no relay yet: the server you and your friends chat through.")
        choose_relay(store)
    host, port, tls, pin = chat_destination(args, store)
    here = own_relay(store, store.home / "relay") if args.host is None else None
    address = None
    if here is not None and found_by_itself(here):  # set up by 'chatty host': its address may have changed
        name, address = recheck_address(store, here, here.port)
        here = Relay(name, here.port, here.fingerprint)
        host = name
    try:
        asyncio.run(_chat(host, port, tls, pin, store, identity, args.max_file_size * 2**20,
                          here=here, address=address, simple=args.simple))
    except KeyboardInterrupt:
        print()


def chat_destination(args, store: KeyStore):
    """``(host, port, TLS context, certificate pin)``: as given, else your saved relay.

    Always TLS: pinned to a fingerprint if there is one, else checked by the
    system's certificate authorities.
    """
    if args.host is None:
        if args.port or args.fingerprint:
            raise CliError("--port and --fingerprint need a HOST; without one, your saved relay is used")
        relay = store.relay()  # trusted: from your signed store
        if relay is None:
            raise CliError("no relay saved yet. Add a friend's invite with 'chatty add <code>', "
                           "or give one: 'chatty relay HOST' or 'chatty chat HOST'")
    else:
        relay = Relay(args.host, args.port or DEFAULT_PORT, args.fingerprint)
    if relay.fingerprint is None:
        return relay.host, relay.port, ssl.create_default_context(), None
    return relay.host, relay.port, None, relay.fingerprint


def login_advice(exc: LoginError) -> str:
    """What to do about a failed login, when there is something to do."""
    cause = exc.__cause__
    if isinstance(cause, ConnectionRefusedError):
        return "Is the relay running? Nothing answers on that port; ask the relay's host."
    if isinstance(exc, PinMismatch):
        return ("If the relay's host tells you they replaced its certificate, ask them for their new "
                "invite code and add it with 'chatty add <code>'. Otherwise do not connect: "
                "someone may be posing as the relay.")
    if isinstance(cause, ssl.SSLCertVerificationError):
        return ("No certificate authority vouches for this relay's certificate. A Chatty relay makes "
                "its own: add the host's invite code with 'chatty add <code>', or pass the "
                "fingerprint 'chatty serve' printed: chatty chat HOST --fingerprint F")
    if "not a member" in str(exc):
        return ("The relay lets in only the contacts of the friend who runs it. Send them your invite "
                "code (below); once they have added it, try again.")
    return ""


async def _chat(host, port, tls, pin, store: KeyStore, identity, max_file_size: int, *,
                here: Relay | None = None, address: hosting.Address | None = None, simple: bool = False) -> None:
    relay = renewing = notices = None
    me = store.username
    screen = open_screen(simple=simple, title=f"Chatty · {me} · relay {host}:{port}"
                                              + (" (on this computer)" if here else ""))
    if here is not None:
        notices = RelayNotices(screen.show)

        def knocked(username: str, key: PublicIdentity) -> None:
            if username != me and key != identity.public:  # not you, turned away while your list is untrusted
                notices.knock(username, key)

        relay = await start_relay_here(store, here, on_refused=knocked)
        if relay is None:
            notices = None  # another relay serves the port: nobody knocks here
        if address is not None and address.lease:
            renewing = asyncio.create_task(keep_forwarding(address, here.port))
    try:
        listener = TerminalListener(screen.show, groups=lambda: _read_or_empty(store.groups))
        inbox = FileInbox(downloads_folder(store.home), listener, max_size=max_file_size)
        client = ChattyClient(me, identity, LiveContacts(store), listener, inbox=inbox)
        await connect(client, host, port, tls, pin, store, here=here)
        with notices_from_the_relay(notices):
            await chat_until_done(screen, client, store, max_file_size, host, port, notices=notices)
    finally:
        if renewing:
            renewing.cancel()
        if relay is not None:
            await relay.stop()


async def chat_until_done(screen: Screen, client: ChattyClient, store: KeyStore, max_file_size: int,
                          host: str, port: int, *, notices: RelayNotices | None = None) -> None:
    app = screen if isinstance(screen, ChatApp) else None
    shell = ChatShell(client, store, screen.show, max_file_size=max_file_size,
                      ask=screen.read_line, echo=app is not None, menu=app is not None,
                      requests=notices.requests if notices is not None else None)
    if app is not None:
        app.attach(shell)
        app.connection = "connected"
    screen.show(notice(f"connected to {host}:{port} as {store.username}"))
    if notices is not None:
        screen.show(notice("your relay runs in this chat: friends can chat while it is open. "
                           "When a friend with your invite code connects, you are asked here to let them in"))
    shell.greet()
    receiver = asyncio.create_task(client.run())
    try:
        await converse(screen, shell, receiver)
    finally:
        await shell.close()
        await client.close()
        await asyncio.gather(receiver, return_exceptions=True)
        await screen.close()


WAIT_TO_BE_LET_IN = 5.0  # seconds between tries, while the relay's host has not let you in yet


async def connect(client: ChattyClient, host: str, port: int, tls, pin, store: KeyStore, *,
                  here: Relay | None) -> None:
    """Log in, explaining what went wrong. At a terminal, wait while the relay's
    host has not let you in yet, and offer to try again after anything else
    (say, once your friend has started the relay)."""
    waiting = False
    while True:
        try:
            if here is not None:  # your own relay, on this computer: no trip through the router
                await client.connect("127.0.0.1", here.port, pin=here.fingerprint, name=here.host)
            else:
                await client.connect(host, port, ssl=tls, pin=pin)
            if waiting:
                print("You are in.")
            return
        except LoginError as exc:
            if "not a member" in str(exc) and interactive():
                if not waiting:
                    print(waiting_to_be_let_in(store))
                    waiting = True
                await asyncio.sleep(WAIT_TO_BE_LET_IN)
                continue
            advice = login_advice(exc)
            if "not a member" in str(exc):
                advice += "\n" + _read_or_none(lambda: Invite(store.username, store.public_key, store.relay()).encode())
            message = f"{exc}\n{advice}" if advice else str(exc)
            if not interactive():
                raise ClientError(message) from exc
            print(f"{message}\n", file=sys.stderr)
            if not await asyncio.to_thread(confirm_default_yes, "Try again?"):
                raise ClientError("not connected") from exc


def waiting_to_be_let_in(store: KeyStore) -> str:
    fingerprint = _read_or_none(lambda: store.public_key.fingerprint)
    code = _read_or_none(lambda: Invite(store.username, store.public_key, store.relay()).encode())
    return (
        "The relay's host has not let you in yet. Their chat asks them to: call them, and read\n"
        f"your safety numbers to each other. Yours: {fingerprint}\n"
        "If their relay does not run in their chat, send them your invite code instead:\n"
        f"{code}\n"
        "Waiting for them... (Ctrl-C to stop)"
    )


async def start_relay_here(store: KeyStore, relay: Relay,
                           on_refused: Callable[[str, PublicIdentity], None] | None = None) -> RelayServer | None:
    """Run your relay inside the chat, for you and your contacts, as 'chatty serve' would.
    None if one runs already (say, 'chatty serve' in another terminal): the chat uses that one."""
    harden_process()  # before the relay's private key is read
    cert, key = ensure_certificate(store.home / "relay", relay.host)
    if certificate_fingerprint(cert) != relay.fingerprint:
        raise CliError("the relay certificate in your Chatty home is not the one your relay uses")
    server = RelayServer(name=relay.host, members=LiveMembers(store), on_refused=on_refused)
    try:
        await server.start("0.0.0.0", relay.port, ssl=server_tls(str(cert), str(key)))
    except OSError as exc:
        print(f"Your relay is not started here: port {relay.port} is in use ({exc.strerror or exc}). "
              f"If 'chatty serve' runs on this computer, the chat uses that one.")
        return None
    asyncio.create_task(server.serve_forever())
    return server


class RelayNotices(logging.Handler):
    """Your relay, running in this chat: who asks to join it, and its warnings.

    A friend who is not your contact yet is turned away by your relay, which
    has checked that they hold the key they log in with. They are kept in
    ``requests`` for /accept, so you never need their invite code: comparing
    safety numbers is what makes the key trustworthy, as it is for a code.

    Anyone on the internet can knock, as often as they like, so only the
    latest few requests are kept, the same notice is shown at most once a
    minute, and at most a few a minute in all: enough to know, never enough
    to flood your chat.
    """

    REPEAT_AFTER = 60.0  # seconds before the same notice is shown again
    MOST_PER_MINUTE = 5
    MOST_REQUESTS = 20

    def __init__(self, show: Callable[[str], None], clock: Callable[[], float] = time.monotonic):
        super().__init__(logging.WARNING)  # who comes and goes: the relay's business, not yours
        self.requests: dict[str, PublicIdentity] = {}  # username -> the key they proved, oldest first
        self._show = show
        self._clock = clock
        self._shown: dict[str, float] = {}  # notice -> when it was last shown

    def knock(self, username: str, key: PublicIdentity) -> None:
        """Your relay turned ``username`` away: not one of your contacts."""
        self.requests.pop(username, None)
        self.requests[username] = key  # the latest key they came with
        while len(self.requests) > self.MOST_REQUESTS:
            del self.requests[next(iter(self.requests))]
        self._tell(f"{username} asks to join your relay. Call them, compare safety numbers, "
                   f"and let them in: /accept {username}")

    def emit(self, record: logging.LogRecord) -> None:
        text = f"your relay: {record.getMessage()}"
        self._tell(text if record.levelno < logging.ERROR else f"WARNING: {text}")

    def _tell(self, text: str) -> None:
        now = self._clock()
        self._shown = {seen: at for seen, at in self._shown.items() if now - at < self.REPEAT_AFTER}
        if text in self._shown or len(self._shown) >= self.MOST_PER_MINUTE:
            return
        self._shown[text] = now
        self._show(notice(text))


@contextlib.contextmanager
def notices_from_the_relay(notices: RelayNotices | None) -> Iterator[None]:
    if notices is None:
        yield
        return
    logger = logging.getLogger("chatty")
    level, propagate = logger.level, logger.propagate
    logger.addHandler(notices)
    logger.setLevel(logging.WARNING)
    logger.propagate = False  # nothing printed over the chat
    try:
        yield
    finally:
        logger.removeHandler(notices)
        logger.setLevel(level)
        logger.propagate = propagate


async def converse(screen: Screen, shell: ChatShell, connection: asyncio.Future) -> None:
    """Handle what you type until you leave, or until ``connection`` (receiving) ends."""
    while True:
        next_line = asyncio.create_task(screen.read_line(shell.prompt()))
        done, _ = await asyncio.wait({next_line, connection}, return_when=asyncio.FIRST_COMPLETED)
        if connection in done:
            next_line.cancel()
            await asyncio.gather(next_line, return_exceptions=True)  # the terminal is restored
            await screen.connection_lost()
            return
        line = next_line.result()
        if line is None or not await shell.handle_line(line):
            return


def downloads_folder(home: Path) -> Path:
    """Where received files are saved: a folder of Chatty's own in your Downloads, if you have one."""
    downloads = Path.home() / "Downloads"
    return downloads / "chatty" if downloads.is_dir() else home / "received"


def open_screen(*, simple: bool = False, title: str = "Chatty") -> Screen:
    """The app for a person at a terminal (or the simple screen, if asked for);
    plain lines for pipes and scripts."""
    if sys.stdin.isatty() and sys.stdout.isatty() and os.environ.get("TERM") != "dumb":
        return RichScreen() if simple else ChatApp(title=title)
    return PlainScreen(_stdin_lines)


def _stdin_lines() -> asyncio.Queue:
    """Read stdin in a daemon thread (so it never blocks exit); None means EOF."""
    loop = asyncio.get_running_loop()
    queue: asyncio.Queue = asyncio.Queue()

    def pump() -> None:
        try:
            try:
                for line in sys.stdin:
                    loop.call_soon_threadsafe(queue.put_nowait, line)
            except (OSError, ValueError):  # unreadable (say, not UTF-8): end as at EOF, not hang
                pass
            loop.call_soon_threadsafe(queue.put_nowait, None)
        except RuntimeError:  # event loop already closed
            pass

    threading.Thread(target=pump, daemon=True).start()
    return queue


def typed_path(text: str) -> Path:
    """A path as typed, or as a terminal pastes a file dropped into it: maybe quoted, or with
    its spaces escaped, maybe starting with ~."""
    text = text.strip()
    if len(text) > 1 and text[0] == text[-1] and text[0] in "'\"":
        text = text[1:-1]
    else:
        text = text.replace("\\ ", " ")
    return Path(text).expanduser()


def _read_or_empty(read: Callable[[], dict]) -> dict:
    """Fail closed: a store that became unreadable mid-chat (e.g. tampered with) is empty."""
    try:
        return read()
    except KeyStoreError:
        return {}


def _read_or_none(read: Callable[[], object]):
    """Fail closed, for a single thing: None while the store cannot be trusted."""
    try:
        return read()
    except KeyStoreError:
        return None


class LiveContacts(Mapping[str, PublicIdentity]):
    """The store's contacts, re-read on every access.

    A chat can run for hours: removing or re-keying a compromised contact in
    another terminal must take effect in it at once, not after a restart.
    """

    def __init__(self, store: KeyStore):
        self._store = store

    def _current(self) -> dict[str, PublicIdentity]:
        return _read_or_empty(self._store.contacts)

    def __getitem__(self, name: str) -> PublicIdentity:
        return self._current()[name]

    def __iter__(self) -> Iterator[str]:
        return iter(self._current())

    def __len__(self) -> int:
        return len(self._current())


class LiveMembers(LiveContacts):
    """A relay's allowlist: its operator and the operator's verified contacts,
    re-read at every login, so adding or removing a friend takes effect at once.

    Fails closed: while the store cannot be trusted (tampered with, rolled
    back, unreadable), nobody is admitted, the operator included, and the
    reason is logged. The relay keeps running so that a fixed store (or
    'chatty reanchor') brings it back without a restart.
    """

    def _current(self) -> dict[str, PublicIdentity]:
        try:
            return {**self._store.contacts(), self._store.username: self._store.public_key}
        except KeyStoreError as exc:
            log.error("admitting nobody: your contact list cannot be trusted: %s", exc)
            return {}


# --- interactive chat -----------------------------------------------------------

class TerminalListener(ClientListener):
    def __init__(self, out: Callable[[str], None] = print,
                 clock: Callable[[], str] = lambda: time.strftime("%H:%M"),
                 groups: Callable[[], dict[str, list[str]]] = dict):
        self._out = out
        self._clock = clock
        self._groups = groups

    def on_message(self, sender: str, text: str, group: str | None) -> None:
        where, chat = self._where(sender, group)
        self._out(Line(("time", f"[{self._clock()}] "), *where, ("sender", sender), ("", f": {text}"),
                       chat=chat, incoming=True))

    def _where(self, sender: str, group: str | None) -> tuple[list[tuple[str, str]], str]:
        """The group label to show, and the chat the line goes to."""
        if not group:
            return [], chat_key(sender, group=False)
        # The sender picks the label, so confirm it against *your* groups.
        if sender in self._groups().get(group, []):
            return [("group", f"[{group}] ")], chat_key(group, group=True)
        # Not your group: it goes to the sender's own chat, with the label marked.
        return [("warning", f"[{group} (unconfirmed)] ")], chat_key(sender, group=False)

    def on_file(self, sender: str, name: str, size: int, path: Path, group: str | None) -> None:
        where, chat = self._where(sender, group)
        self._out(Line(("time", f"[{self._clock()}] "), *where, ("sender", sender),
                       ("", f" {file_saved(name, size, path)}"), chat=chat, incoming=True))

    def on_notice(self, text: str) -> None:
        self._out(notice(text))


class ChatShell:
    """Turns typed lines into actions. Kept apart from networking so it is testable.

    ``ask`` reads an answer (yes or no) for the commands that need one, such
    as /add; without it they say how to do it in a terminal instead. ``echo``
    shows what you send as a line of its own, for the app, where what you
    typed is not left on the screen. ``requests`` are the friends your relay
    turned away (when it runs in this chat), for /accept.
    """

    HELP = "\n".join([
        "  Talking",
        "  /to <contact|group>          talk to someone; then just type your messages",
        "  /msg <contact|group> <text>  send one message elsewhere, staying where you are",
        "  /send [<name>] <file>        send a file, to the current chat or to <name>",
        "  Friends",
        "  /invite                      show your invite code, to send to friends",
        "  /add <invite code>           add a friend from their invite code",
        "  /accept [<name>]             let in a friend who asks to join your relay",
        "  /verify <contact>            show safety numbers to compare in person",
        "  /remove <contact>            forget a contact",
        "  /newgroup <name> <contacts>  make a group of contacts",
        "  /groupadd <group> <contact>  add a contact to a group",
        "  /contacts                    list contacts and groups",
        "  /help                        show this help",
        "  /quit                        leave",
    ])

    def __init__(self, client, store: KeyStore, out: Callable[[str], None] = print,
                 max_file_size: int = MAX_FILE_SIZE, *,
                 ask: Callable[[str], Awaitable[str | None]] | None = None, echo: bool = False,
                 clock: Callable[[], str] = lambda: time.strftime("%H:%M"),
                 requests: dict[str, PublicIdentity] | None = None, menu: bool = False):
        self.client = client
        self.store = store
        self.out = out
        self.max_file_size = max_file_size
        self.ask = ask
        self.echo = echo
        self.clock = clock
        self.requests = requests
        self.menu = menu  # the app: Enter on an empty line opens a menu of all you can do
        self.current: Conversation | None = None
        self.transfers: set[asyncio.Task] = set()  # files being sent, in the background
        self._commands = {
            "/to": self._to,
            "/msg": self._msg,
            "/send": self._send_file,
            "/invite": self._invite,
            "/add": self._add,
            "/accept": self._accept,
            "/verify": self._verify,
            "/remove": self._remove,
            "/newgroup": self._new_group,
            "/groupadd": self._group_add,
            "/contacts": self._contacts,
            "/help": self._help,
            "/quit": self._quit,
        }

    def prompt(self) -> str:
        """Who what you type goes to."""
        if self.current is None:
            return "> "
        return f"to [{self.current}]> " if self.current.group else f"to {self.current}> "

    def greet(self) -> None:
        """Say who you can talk to; with a single contact, talk to them right away."""
        try:
            contacts, groups = list(self.store.contacts()), list(self.store.groups())
        except KeyStoreError as exc:
            self.out(notice(f"cannot use your contact list: {exc}"))
            return
        if not contacts and self.requests is not None:
            self.out(notice("no contacts yet. Send your invite code to friends: when they connect, "
                            f"you are asked here to let them in. {self._more()}"))
            self._show_invite()
            return
        if not contacts:
            how = "from the menu" if self.menu else "with /add <code>"
            self.out(notice(f"no contacts yet. Send your invite code to a friend, and add theirs here "
                            f"{how}. {self._more()}"))
            self._show_invite()
            return
        self.out(notice(f"contacts: {', '.join(contacts)}" + "".join(f", [{g}]" for g in groups)))
        if len(contacts) == 1:
            self.current = DirectChat(contacts[0])
            self.out(notice(f"talking to {contacts[0]}: just type. {self._more()}"))
        elif self.menu:
            self.out(notice(f"pick who to talk to on the left (Ctrl-N/Ctrl-P), then just type. {self._more()}"))
        else:
            self.out(notice(f"pick who to talk to with /to <name>, then just type. {self._more()}"))

    def _more(self) -> str:
        """Where to find everything else."""
        if self.menu:
            return "Press Enter on an empty line for the menu: everything else is there"
        return "/help for commands"

    # --- for the app: the list of chats --------------------------------------------

    def conversations(self) -> list[Conversation]:
        """Every chat there is: each contact, then each group. Empty if the store cannot be trusted."""
        try:
            contacts, groups = self.store.contacts(), self.store.groups()
        except KeyStoreError:
            return []
        return [*(DirectChat(name) for name in contacts),
                *(GroupChat(name, members) for name, members in groups.items())]

    def open(self, conversation: Conversation | None) -> None:
        """Talk to ``conversation`` from now on (None: nobody)."""
        if conversation is not None:  # as it is now in your store, not as it was listed
            conversation = _read_or_none(lambda: self._resolve(conversation.name, group=conversation.group))
        self.current = conversation

    def completions(self) -> tuple[list[str], list[str], list[str]]:
        try:
            contacts, groups = list(self.store.contacts()), list(self.store.groups())
        except KeyStoreError:
            contacts, groups = [], []
        return list(self._commands), contacts, groups

    # --- talking -------------------------------------------------------------------

    async def handle_line(self, line: str) -> bool:
        """Process one line. Returns False when the user wants to quit."""
        line = line.strip()
        if not line:
            return True
        if line.startswith("/"):
            name, _, rest = line.partition(" ")
            command = self._commands.get(name.lower())
            if command is None:
                self.out(notice("unknown command; type /help"))
                return True
            try:
                return await command(rest.strip()) is not False
            except KeyStoreError as exc:
                # Fail closed: commands read the store before acting, so
                # nothing was sent or changed. The chat itself goes on.
                self.out(notice(f"cannot use your contact list: {exc}"))
                return True
        if self.current is None:
            self.out(notice("choose who to talk to first: /to <contact|group>  (or use /msg)"))
            return True
        await self._send(self.current, line)
        return True

    async def _send(self, conversation: Conversation, text: str) -> None:
        try:
            await self.client.send(conversation, text)
        except ClientError as exc:
            self.out(notice(f"not sent: {exc}"))
            return
        if self.echo:
            group = [("group", f"[{conversation}] ")] if conversation.group else []
            self.out(Line(("time", f"[{self.clock()}] "), *group, ("own", "you"), ("", f": {text}"),
                          chat=chat_key(conversation.name, group=conversation.group is not None)))

    def _resolve(self, name: str, *, group: str | None | bool = None) -> Conversation | None:
        """The group or contact called ``name`` (a group first, as /to always did);
        ``group`` true or false asks for only that kind."""
        members = self.store.group(name) if group is not False else None
        if members:
            return GroupChat(name, members)
        if not group and self.store.contact(name):
            return DirectChat(name)
        return None

    async def _to(self, rest: str) -> None:
        if not rest:
            self.out(notice("usage: /to <contact|group>"))
            return
        conversation = self._resolve(rest)
        if conversation is None:
            self.out(notice(f"unknown contact or group {rest!r}"))
            return
        self.current = conversation
        self.out(notice(f"now talking to {conversation}"))

    async def _msg(self, rest: str) -> None:
        name, _, text = rest.partition(" ")
        if not name or not text.strip():
            self.out(notice("usage: /msg <contact|group> <text>"))
        elif (conversation := self._resolve(name)) is None:
            self.out(notice(f"unknown contact or group {name!r}"))
        else:
            await self._send(conversation, text.strip())

    async def _send_file(self, rest: str) -> None:
        if not rest:
            self.out(notice("usage: /send <file>, or /send <contact|group> <file>"))
            return
        name, _, path = rest.partition(" ")
        conversation = self._resolve(name) if path.strip() else None
        if conversation is None:  # the whole line is the file
            conversation, path = self.current, rest
        if conversation is None:
            self.out(notice("choose who to send it to first: /to <contact|group>, or /send <contact|group> <file>"))
            return
        try:
            outgoing = OutgoingFile.open(typed_path(path), self.max_file_size)
        except FileError as exc:
            self.out(notice(f"not sent: {exc}"))
            return
        self.out(notice(f"sending {outgoing.name} ({human_size(outgoing.size)}) to {conversation}; "
                        f"you can go on chatting"))
        transfer = asyncio.create_task(self._transfer(conversation, outgoing))
        self.transfers.add(transfer)
        transfer.add_done_callback(self.transfers.discard)

    async def _transfer(self, conversation: Conversation, outgoing: OutgoingFile) -> None:
        shown = 0  # percent

        def progress(part) -> None:
            nonlocal shown
            percent = 100 * (part.index + 1) // part.count // 25 * 25
            if shown < percent < 100:
                shown = percent
                self.out(notice(f"sending {outgoing.name} to {conversation}: {percent}%"))

        parts = outgoing.parts()
        try:
            await self.client.send_file(conversation, parts, progress)
        except (ClientError, FileError, ProtocolError, OSError) as exc:
            self.out(notice(f"stopped sending {outgoing.name}: {exc}"))
        except asyncio.CancelledError:
            self.out(notice(f"stopped sending {outgoing.name}: the chat ended"))
            raise
        else:
            self.out(notice(f"sent {outgoing.name} to {conversation}"))
        finally:
            parts.close()

    async def close(self) -> None:
        """Stop sending files."""
        for transfer in self.transfers:
            transfer.cancel()
        await asyncio.gather(*self.transfers, return_exceptions=True)

    async def _verify(self, rest: str) -> None:
        if not rest:
            self.out(notice("usage: /verify <contact>"))
            return
        key, own = self.store.contact(rest), self.store.public_key
        if key is None:
            self.out(notice(f"unknown contact {rest!r}"))
            return
        self.out(f"  {rest}'s safety number:  {key.fingerprint}")
        self.out(f"  your safety number:     {own.fingerprint}")
        self.out("  Compare both with them in person or on a call. If they differ, stop using this contact.")

    async def _contacts(self, rest: str) -> None:
        contacts, groups = self.store.contacts(), self.store.groups()
        if not contacts:
            self.out(notice("no contacts yet: add a friend with /add <their invite code>"))
        for name, key in contacts.items():
            self.out(f"  {name:<16} {key.fingerprint}")
        for name, members in groups.items():
            self.out(f"  [{name}] {', '.join(members)}")

    # --- friends -------------------------------------------------------------------

    def _show_invite(self) -> None:
        try:
            code = Invite(self.store.username, self.store.public_key, self.store.relay()).encode()
            fingerprint = self.store.public_key.fingerprint
        except KeyStoreError as exc:
            self.out(notice(f"cannot use your contact list: {exc}"))
            return
        self.out(notice("your invite code (not secret; send it to friends, they add it with /add):"))
        self.out(code)
        self.out(notice(f"your safety number, to compare with theirs on a call or in person: {fingerprint}"))

    async def _invite(self, rest: str) -> None:
        self._show_invite()

    async def _yes(self, question: str) -> bool | None:
        """Ask a yes/no question; None when you left the chat instead of answering."""
        self.out(notice(question))
        answer = await self.ask(YES_OR_NO)
        if answer is None:
            return None
        return answer.strip().lower() in ("y", "yes")

    def _needs_terminal(self, command: str) -> bool:
        if self.ask is None:
            self.out(notice(f"this chat cannot ask you questions: use '{command}' in a terminal"))
            return True
        return False

    async def _add(self, rest: str) -> bool | None:
        if not rest:
            self.out(notice("usage: /add <invite code>   (the chatty1.... line a friend sent you)"))
            return None
        try:
            invite = Invite.decode(rest)
        except InviteError as exc:
            self.out(notice(f"not added: {exc}"))
            return None
        if invite.username == self.store.username or invite.key == self.store.public_key:
            self.out(notice("not added: that is your own invite code. Send it to friends, and add theirs"))
            return None
        added = await self._verify_and_add(invite.username, invite.key, "chatty add <code>")
        if added is not True:
            return added
        self.out(notice("they need your invite code too, if they do not have it yet (/invite)"))
        relay, current = invite.relay, self.store.relay()
        if relay is not None and current is None:
            self.store.set_relay(relay)
            self.out(notice(f"your relay is now {describe_relay(relay)}"))
        elif relay is not None and relay != current:
            self.out(notice(f"{invite.username} uses another relay, {describe_relay(relay)}; you stay on yours. "
                            f"To switch: {relay_command(relay)}"))
        return None

    async def _accept(self, rest: str) -> bool | None:
        waiting = self.requests or {}
        if not rest and len(waiting) == 1:
            rest = next(iter(waiting))  # the one friend waiting: no need to name them
        if not rest:
            if self.requests is None:
                self.out(notice("your relay does not run in this chat: add friends with /add <their invite code>"))
            elif not waiting:
                self.out(notice("nobody is asking to join your relay right now"))
            else:
                self.out(notice(f"asking to join: {', '.join(waiting)}. Let one in with /accept <name>"))
            return None
        key = waiting.get(rest)
        if key is None:
            self.out(notice(f"{rest!r} is not asking to join your relay. They connect with your invite "
                            f"code, then you are asked here"))
            return None
        added = await self._verify_and_add(rest, key, "chatty add <code>")
        if added is True:
            waiting.pop(rest, None)
            self.out(notice(f"{rest} gets in at their next try, in a few seconds"))
        return None if added is True else added

    async def _verify_and_add(self, name: str, key: PublicIdentity, terminal_command: str) -> bool | None:
        """Compare safety numbers with ``name``, then add them with ``key``. True if added,
        False if you left the chat instead of answering, else None (and you are told why)."""
        known = self.store.contact(name)
        if known == key:
            self.out(notice(f"{name} is a contact already. /to {name} to talk"))
            return None
        if known is not None:
            self.out(notice(f"not added: {name} is already stored with a DIFFERENT key. If you have "
                            f"verified the new one with them, /remove {name} first, then add it"))
            return None
        if self._needs_terminal(terminal_command):
            return None
        theirs = f"{name}'s safety number:"
        self.out(notice(f"{theirs} {key.fingerprint}"))
        self.out(notice(f"{'your safety number:':<{len(theirs)}} {self.store.public_key.fingerprint}"))
        self.out(notice(f"Call {name} (or meet) and read both numbers aloud. "
                        f"If someone is posing as {name}, they will not match."))
        answer = await self._yes(f"Do they match what {name} reads to you? (yes/no)")
        if answer is None:
            return False
        if not answer:
            self.out(notice(f"{name} not added"))
            return None
        try:
            self.store.add_contact(name, key)
        except KeyStoreError as exc:
            self.out(notice(f"not added: {exc}"))
            return None
        if self.current is None:  # talking to nobody yet: talk to them (and say so there)
            self.open(DirectChat(name))
            self.out(notice(f"added {name}"))
            self.out(notice(f"talking to {name}: just type"))
        else:
            self.out(notice(f"added {name}; talk to them with /to {name}"))
        return True

    async def _remove(self, rest: str) -> bool | None:
        if not rest:
            self.out(notice("usage: /remove <contact>"))
            return None
        if self.store.contact(rest) is None:
            self.out(notice(f"unknown contact {rest!r}"))
            return None
        if self._needs_terminal(f"chatty remove-contact {rest}"):
            return None
        answer = await self._yes(f"Remove {rest}? Nothing more is sent to or accepted from them, and "
                                 f"they can no longer log in to a relay you run. (yes/no)")
        if answer is None:
            return False
        if not answer:
            self.out(notice(f"kept {rest}"))
            return None
        self.store.remove_contact(rest)
        if self.current is not None and rest in self.current.recipients():
            self.open(self.current if self.current.group else None)
        self.out(notice(f"removed {rest}"))
        return None

    async def _new_group(self, rest: str) -> None:
        name, *members = rest.split() or [""]
        if not members:
            self.out(notice("usage: /newgroup <name> <contact> [<contact>...]"))
            return
        try:
            self.store.create_group(name, members)
        except KeyStoreError as exc:
            self.out(notice(f"no group made: {exc}"))
            return
        self.out(notice(f"made group {name}: {', '.join(members)}. Each of them should make the same "
                        f"group, or your messages show as (unconfirmed) to them. /to {name} to talk"))

    async def _group_add(self, rest: str) -> None:
        name, _, member = rest.partition(" ")
        if not name or not member.strip():
            self.out(notice("usage: /groupadd <group> <contact>"))
            return
        try:
            self.store.add_group_member(name, member.strip())
        except KeyStoreError as exc:
            self.out(notice(f"not added: {exc}"))
            return
        if self.current is not None and self.current.group == name:
            self.open(self.current)  # send to the new member too
        self.out(notice(f"added {member.strip()} to {name}"))

    async def _help(self, rest: str) -> None:
        if self.menu:
            self.out("  No need to remember these: press Enter on an empty line for the menu.")
        self.out(self.HELP)

    async def _quit(self, rest: str) -> bool:
        return False


# --- argument parsing -----------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="chatty", description="End-to-end encrypted chat for friends.")
    parser.add_argument("--home", type=Path, default=default_home(),
                        help="where your keys are kept (default: $CHATTY_HOME or ~/.chatty)")
    sub = parser.add_subparsers(metavar="<command>", dest="command",
                                description="Without a command: 'setup' the first time, then 'chat'.")

    sub.add_parser("setup", help="get started: create your identity, optionally add a friend's invite"
                   ).set_defaults(func=cmd_setup)

    sub.add_parser("invite", help="show your invite code and safety number, for friends to add you"
                   ).set_defaults(func=cmd_invite)

    p = sub.add_parser("add", help="add a friend from their invite code, after verifying it")
    p.add_argument("--yes", action="store_true",
                   help="skip the verification question (for scripts; never switches relays)")
    p.add_argument("code", help="their invite code (chatty1....)")
    p.set_defaults(func=cmd_add)

    p = sub.add_parser("relay", help="show or set the relay you chat on")
    p.add_argument("host", nargs="?", type=relay_name, help="the relay's name, e.g. relay.example.org")
    p.add_argument("--port", type=port_number, default=DEFAULT_PORT)
    p.add_argument("--fingerprint", type=fingerprint_arg,
                   help="SHA-256 of the relay's own certificate, as 'chatty serve' prints it "
                        "(without: the certificate must be signed by a certificate authority)")
    p.set_defaults(func=cmd_relay)

    p = sub.add_parser("remove-contact", help="forget a contact")
    p.add_argument("name")
    p.set_defaults(func=cmd_remove_contact)

    sub.add_parser("contacts", help="list contacts").set_defaults(func=cmd_contacts)
    sub.add_parser("reanchor", help="trust store.json after restoring it from a backup on purpose"
                   ).set_defaults(func=cmd_reanchor)

    p = sub.add_parser("group", help="list groups, or create one or add to it")
    p.set_defaults(func=cmd_groups)
    group = p.add_subparsers(metavar="<action>")
    p = group.add_parser("create", help="create a group of contacts")
    p.add_argument("name")
    p.add_argument("members", nargs="+")
    p.set_defaults(func=cmd_group_create)
    p = group.add_parser("add", help="add a contact to a group")
    p.add_argument("name")
    p.add_argument("member")
    p.set_defaults(func=cmd_group_add)

    p = sub.add_parser("host", help="make this computer the relay: find its address, open the port "
                                    "on your router, and add the relay to your invite")
    p.add_argument("--port", type=port_number, default=DEFAULT_PORT)
    p.set_defaults(func=cmd_host)

    p = sub.add_parser("serve", help="run a relay server")
    p.add_argument("--name", type=relay_name,
                   help="the address friends use to connect, e.g. relay.example.org "
                        "(default: your relay on this computer, found and set up by itself)")
    p.add_argument("--host", default="0.0.0.0")
    p.add_argument("--port", type=listen_port, help=f"default: your relay's, or {DEFAULT_PORT}")
    p.add_argument("--members", type=Path,
                   help="JSON allowlist {username: public key} (default: you and your contacts)")
    p.add_argument("--dir", type=Path,
                   help="where the relay's own certificate is kept (default: relay/ in your Chatty home)")
    p.add_argument("--tls-cert", help="use this TLS certificate (PEM) instead of the relay's own")
    p.add_argument("--tls-key", help="TLS private key (PEM) of --tls-cert")
    p.add_argument("-v", "--verbose", action="store_true")
    p.set_defaults(func=cmd_serve)

    p = sub.add_parser("chat", help="connect to a relay and chat (default: your saved relay)")
    p.add_argument("host", nargs="?", type=relay_name, help="a relay other than your saved one")
    p.add_argument("--port", type=port_number)
    p.add_argument("--fingerprint", type=fingerprint_arg,
                   help="the relay's certificate fingerprint, as 'chatty serve' prints it "
                        "(without: a certificate authority must vouch for its certificate)")
    p.add_argument("--max-file-size", type=megabytes, default=MAX_FILE_SIZE // 2**20, metavar="MB",
                   help=f"the largest file you send or accept (default: {MAX_FILE_SIZE // 2**20} MB)")
    p.add_argument("--simple", action="store_true",
                   help="a plain prompt instead of the full-screen app (e.g. for screen readers)")
    p.set_defaults(func=cmd_chat)
    return parser


def main(argv: list[str] | None = None) -> int:
    # Each line at once, also into a pipe (a script, a log file, Git Bash on Windows):
    # the relay and the chat print while they wait, and nothing may stay in a buffer.
    # There, Windows encodes in its code page: a letter it lacks becomes "?", not a crash.
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(line_buffering=True, errors="replace")
    parser = build_parser()
    argv = sys.argv[1:] if argv is None else argv
    if argv[:1] in (["help"], ["/help"]):  # how people ask, as in the chat: same as --help
        argv = [*argv[1:], "--help"]
    args = parser.parse_args(argv)
    if args.command is None:  # plain `chatty`: set up the first time, then chat
        default = "chat" if KeyStore(args.home).exists() else "setup"
        args = parser.parse_args([*argv, default])
    try:
        args.func(args, KeyStore(args.home))
    except (CliError, KeyStoreError, ClientError, CryptoError, OSError, ssl.SSLError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:  # Ctrl-C at a prompt
        print("\nstopped", file=sys.stderr)
        return 130
    return 0


if __name__ == "__main__":
    sys.exit(main())
