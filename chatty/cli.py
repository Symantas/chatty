"""Command-line interface: ``chatty <command>``. Run ``chatty --help`` for usage."""

from __future__ import annotations

import argparse
import asyncio
import getpass
import json
import logging
import os
import ssl
import sys
import threading
import time
from collections.abc import Iterator, Mapping
from pathlib import Path
from typing import Callable

from . import hosting
from .chats import Conversation, DirectChat, GroupChat
from .client import ChattyClient, ClientError, ClientListener, LoginError, PinMismatch
from .crypto import CryptoError, PublicIdentity
from .files import MAX_FILE_SIZE, FileError, FileInbox, OutgoingFile, file_saved, human_size
from .hardening import harden_process
from .invite import Invite, InviteError
from .keystore import KeyStore, KeyStoreError, Relay
from .protocol import SERVER_NAME, USERNAME, ConnectionClosed, ProtocolError
from .screen import Line, PlainScreen, RichScreen, Screen, notice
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


def print_identity(username: str, key: PublicIdentity) -> None:
    print(f"username:       {username}")
    print(f"public key:     {key.hex()}")
    print(f"safety number:  {key.fingerprint}")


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

def cmd_init(args, store: KeyStore) -> None:
    if store.exists():
        raise CliError(f"an identity already exists in {store.home}")
    name = username_from(args.username)
    identity = store.create(name, ask_passphrase(confirm=True))
    warn_if_unanchored(store)
    print(f"Created your Chatty identity in {store.home}\n")
    print_identity(name, identity.public)
    print("\nSend your username and public key to your friends, then compare the")
    print("safety number with each of them in person or on a call.")


def cmd_setup(args, store: KeyStore) -> None:
    if store.exists():
        raise CliError(f"you are already set up in {store.home}. Start chatting with: chatty")
    print("Welcome to Chatty! Three questions and you are ready.")
    username = ask_username()
    print("Choose a passphrase of at least 8 characters. It locks your keys on this computer;")
    print("nobody can recover it for you.")
    identity = store.create(username, ask_passphrase(confirm=True))
    warn_if_unanchored(store)
    print(f"Created your identity in {store.home}.\n")
    invite = ask_invite()
    if invite is not None:
        try:
            verify_invite(invite, yes=False)
            add_invited(store, invite, ask=True)  # the new store is unlocked already
        except (CliError, KeyStoreError) as exc:
            print(f"{exc}. You can add them later with: chatty add <code>")
    hosting_here = store.relay() is None and ask_to_host()
    if hosting_here:
        try:
            host_relay(store, DEFAULT_PORT)
        except CliError as exc:  # your identity is made: finish, and say how to go on
            print(f"{exc}. Or try again later: chatty host")
            hosting_here = False
    print("\nAll set. This is your invite code; send it to your friends:")
    print(Invite(username, identity.public, store.relay()).encode())
    print(f"When they add you, compare your safety number with theirs: {identity.public.fingerprint}")
    if hosting_here:
        print("Start the relay with 'chatty serve' and leave it running; then chat in another terminal: chatty")
    else:
        print("Then start chatting with: chatty" if store.relay() else
              "To chat you need a relay: add the invite of a friend who runs one ('chatty add <code>'), "
              "or run one on this computer ('chatty host').")


def ask_to_host() -> bool:
    print("\nFriends chat through a relay: a small server one of you runs, which passes along")
    print("messages it cannot read. It has to be running while you chat.")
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
    print("Start the relay with 'chatty serve' and leave it running; then chat in another terminal: chatty")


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


def cmd_whoami(args, store: KeyStore) -> None:
    identity = unlock(store)  # shows the key you really hold, not what a file claims
    print_identity(store.username, identity.public)


def cmd_add_contact(args, store: KeyStore) -> None:
    key = PublicIdentity.from_hex(args.key)
    confirm_safety_number(args.name, key, args.yes)
    unlock(store, quiet=True)
    store.add_contact(args.name, key)
    print(f"Added {args.name}.")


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
    if args.no_tls and (args.tls_cert or args.tls_key):
        raise CliError("--no-tls does not go with --tls-cert/--tls-key")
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
    if operator is None or args.no_tls or args.tls_cert:
        raise CliError("give the address friends connect to with --name (only your own relay, "
                       "with its own certificate, is found by itself)")
    relay = own_relay(operator, args.dir or operator.home / "relay")
    if relay is None:
        relay = host_relay(operator, args.port or DEFAULT_PORT, directory=args.dir)
        args.name, args.port = relay.host, relay.port
        return None
    args.port = args.port or relay.port
    print("Checking your address: asking your router (UPnP), then a 'what is my IP' service...")
    address = hosting.find_address(args.port)
    show_address(address, args.port)
    if address.public and address.public != relay.host and address.public != address.local:
        operator.set_relay(Relay(address.public, args.port, relay.fingerprint))
        print(f"Your public address changed from {relay.host} to {address.public}. Friends must set it: "
              f"{relay_command(Relay(address.public, args.port, relay.fingerprint))}")
        args.name = address.public
    else:
        args.name = relay.host
    return address


def relay_members(args, store: KeyStore) -> tuple[Mapping[str, PublicIdentity] | None, KeyStore | None]:
    """Who may log in (None: anyone), and the operator's unlocked store if that decides it."""
    if args.members:
        return load_members(args.members), None
    if args.open:
        return None, None
    if not store.exists():
        raise CliError(
            f"no Chatty identity in {store.home}, so there is no contact list to admit. Run "
            "'chatty setup' first (then you and your contacts may use the relay), or pass "
            "--members FILE, or --open to let anyone in"
        )
    unlock(store)
    return LiveMembers(store), store


def relay_tls(args, store: KeyStore) -> tuple[ssl.SSLContext | None, bytes | None]:
    """The relay's TLS context, and the fingerprint friends pin (None: nothing to pin)."""
    if args.tls_cert or args.tls_key:
        return server_tls(args.tls_cert, args.tls_key), None  # checked by certificate authorities
    if args.no_tls:
        return None, None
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
    elif members is not None:
        access = f"for {len(members)} members from {args.members}"
    else:
        access = "OPEN to anyone who connects"
    print(f"Chatty relay {args.name} on {args.host}:{server.port}, {'TLS' if tls else 'no TLS'}, {access}")
    if tls is None:
        print(f"Friends connect with: chatty chat {args.name} --port {server.port} --no-tls")
    else:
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


def cmd_chat(args, store: KeyStore) -> None:
    identity = unlock(store)
    host, port, tls, pin = chat_destination(args, store)
    try:
        asyncio.run(_chat(host, port, tls, pin, store, identity, args.max_file_size * 2**20))
    except KeyboardInterrupt:
        print()


def chat_destination(args, store: KeyStore):
    """``(host, port, TLS context, certificate pin)``: as given, else your saved relay.

    Always TLS, unless ``--no-tls`` says otherwise: pinned to a fingerprint
    if there is one, else checked by the system's certificate authorities.
    """
    if args.host is None:
        if args.port or args.fingerprint or args.tls or args.tls_ca or args.no_tls:
            raise CliError("--port and the TLS options need a HOST; without one, your saved relay is used")
        relay = store.relay()  # trusted: from your signed store
        if relay is None:
            raise CliError("no relay saved yet. Add a friend's invite with 'chatty add <code>', "
                           "or give one: 'chatty relay HOST' or 'chatty chat HOST'")
    else:
        relay = Relay(args.host, args.port or DEFAULT_PORT, args.fingerprint)
    if args.no_tls:
        return relay.host, relay.port, None, None
    if args.tls_ca:  # trust exactly this certificate (authority)
        return relay.host, relay.port, ssl.create_default_context(cafile=args.tls_ca), None
    if relay.fingerprint is None:
        return relay.host, relay.port, ssl.create_default_context(), None
    return relay.host, relay.port, None, relay.fingerprint


def login_advice(exc: LoginError, *, tls: bool) -> str:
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
    if tls and isinstance(cause, (ConnectionResetError, ssl.SSLError)):
        return ("The relay did not answer in TLS. If it runs without TLS ('chatty serve --no-tls'), "
                "connect with: chatty chat HOST --no-tls")
    if not tls and isinstance(cause, (ConnectionClosed, ConnectionResetError)):
        return "If the relay uses TLS (the default for 'chatty serve'), leave out --no-tls."
    return ""


async def _chat(host, port, tls, pin, store: KeyStore, identity, max_file_size: int) -> None:
    screen = open_screen()
    listener = TerminalListener(screen.show, groups=lambda: _read_or_empty(store.groups))
    inbox = FileInbox(downloads_folder(store.home), listener, max_size=max_file_size)
    client = ChattyClient(store.username, identity, LiveContacts(store), listener, inbox=inbox)
    try:
        await client.connect(host, port, ssl=tls, pin=pin)
    except LoginError as exc:
        advice = login_advice(exc, tls=tls is not None or pin is not None)
        raise ClientError(f"{exc}\n{advice}" if advice else str(exc)) from exc
    screen.show(notice(f"connected to {host}:{port} as {store.username}"))
    shell = ChatShell(client, store, screen.show, max_file_size=max_file_size)
    shell.greet()
    receiver = asyncio.create_task(client.run())
    try:
        await converse(screen, shell, receiver)
    finally:
        await shell.close()
        await client.close()
        await asyncio.gather(receiver, return_exceptions=True)


async def converse(screen: Screen, shell: ChatShell, connection: asyncio.Future) -> None:
    """Handle what you type until you leave, or until ``connection`` (receiving) ends."""
    while True:
        next_line = asyncio.create_task(screen.read_line(shell.prompt()))
        done, _ = await asyncio.wait({next_line, connection}, return_when=asyncio.FIRST_COMPLETED)
        if connection in done:
            next_line.cancel()
            await asyncio.gather(next_line, return_exceptions=True)  # the terminal is restored
            return
        line = next_line.result()
        if line is None or not await shell.handle_line(line):
            return


def downloads_folder(home: Path) -> Path:
    """Where received files are saved: a folder of Chatty's own in your Downloads, if you have one."""
    downloads = Path.home() / "Downloads"
    return downloads / "chatty" if downloads.is_dir() else home / "received"


def open_screen() -> Screen:
    """The rich screen for a person at a terminal; plain lines for pipes and scripts."""
    if sys.stdin.isatty() and sys.stdout.isatty() and os.environ.get("TERM") != "dumb":
        return RichScreen()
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
        self._out(Line(("time", f"[{self._clock()}] "), *self._where(sender, group),
                       ("sender", sender), ("", f": {text}")))

    def _where(self, sender: str, group: str | None) -> list[tuple[str, str]]:
        if not group:
            return []
        # The sender picks the label, so confirm it against *your* groups.
        if sender in self._groups().get(group, []):
            return [("group", f"[{group}] ")]
        return [("warning", f"[{group} (unconfirmed)] ")]

    def on_file(self, sender: str, name: str, size: int, path: Path, group: str | None) -> None:
        self._out(Line(("time", f"[{self._clock()}] "), *self._where(sender, group),
                       ("sender", sender), ("", f" {file_saved(name, size, path)}")))

    def on_notice(self, text: str) -> None:
        self._out(notice(text))


class ChatShell:
    """Turns typed lines into actions. Kept apart from networking so it is testable."""

    HELP = "\n".join([
        "  /to <contact|group>        talk to someone; then just type your messages",
        "  /msg <contact> <text>      send one direct message",
        "  /group <group> <text>      send one message to a group",
        "  /send [<name>] <file>      send a file, to the current chat or to <name>",
        "  /verify <contact>          show safety numbers to compare in person",
        "  /contacts                  list contacts and groups",
        "  /help                      show this help",
        "  /quit                      leave",
    ])

    def __init__(self, client, store: KeyStore, out: Callable[[str], None] = print,
                 max_file_size: int = MAX_FILE_SIZE):
        self.client = client
        self.store = store
        self.out = out
        self.max_file_size = max_file_size
        self.current: Conversation | None = None
        self.transfers: set[asyncio.Task] = set()  # files being sent, in the background
        self._commands = {
            "/to": self._to,
            "/msg": self._msg,
            "/group": self._group,
            "/send": self._send_file,
            "/verify": self._verify,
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
        if not contacts:
            self.out(notice("no contacts yet: add a friend with 'chatty add <code>' in another terminal. /help for commands"))
            return
        self.out(notice(f"contacts: {', '.join(contacts)}" + "".join(f", [{g}]" for g in groups)))
        if len(contacts) == 1:
            self.current = DirectChat(contacts[0])
            self.out(notice(f"talking to {contacts[0]}: just type. /to <name> to switch, /help for commands"))
        else:
            self.out(notice("pick who to talk to with /to <name>, then just type. /help for commands"))

    async def handle_line(self, line: str) -> bool:
        """Process one line. Returns False when the user wants to quit."""
        line = line.strip()
        if not line:
            return True
        if line.startswith("/"):
            name, _, rest = line.partition(" ")
            command = self._commands.get(name)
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

    def _resolve(self, name: str) -> Conversation | None:
        members = self.store.group(name)
        if members:
            return GroupChat(name, members)
        if self.store.contact(name):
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
            self.out(notice("usage: /msg <contact> <text>"))
        elif self.store.contact(name) is None:
            self.out(notice(f"unknown contact {name!r}"))
        else:
            await self._send(DirectChat(name), text.strip())

    async def _group(self, rest: str) -> None:
        name, _, text = rest.partition(" ")
        members = self.store.group(name) if name else None
        if not name or not text.strip():
            self.out(notice("usage: /group <group> <text>"))
        elif not members:
            self.out(notice(f"unknown group {name!r}"))
        else:
            await self._send(GroupChat(name, members), text.strip())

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
        for name, key in contacts.items():
            self.out(f"  {name:<16} {key.fingerprint}")
        for name, members in groups.items():
            self.out(f"  [{name}] {', '.join(members)}")

    async def _help(self, rest: str) -> None:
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

    p = sub.add_parser("init", help="create your identity (without the guided setup)")
    p.add_argument("username")
    p.set_defaults(func=cmd_init)

    sub.add_parser("whoami", help="show your public key and safety number (asks for your passphrase)").set_defaults(func=cmd_whoami)

    p = sub.add_parser("add-contact", help="add a friend's public key after verifying it")
    p.add_argument("--yes", action="store_true", help="skip the verification question")
    p.add_argument("name")
    p.add_argument("key", help="their public key (64 hex characters)")
    p.set_defaults(func=cmd_add_contact)

    sub.add_parser("invite", help="show your invite code, for friends to add you (asks for your passphrase)"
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
    sub.add_parser("groups", help="list groups").set_defaults(func=cmd_groups)

    group = sub.add_parser("group", help="manage groups").add_subparsers(metavar="<action>")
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
    access = p.add_mutually_exclusive_group()
    access.add_argument("--members", type=Path,
                        help="JSON allowlist {username: public key} (default: you and your contacts)")
    access.add_argument("--open", action="store_true", help="let anyone log in")
    p.add_argument("--dir", type=Path,
                   help="where the relay's own certificate is kept (default: relay/ in your Chatty home)")
    p.add_argument("--tls-cert", help="use this TLS certificate (PEM) instead of the relay's own")
    p.add_argument("--tls-key", help="TLS private key (PEM) of --tls-cert")
    p.add_argument("--no-tls", action="store_true", help="serve without TLS")
    p.add_argument("-v", "--verbose", action="store_true")
    p.set_defaults(func=cmd_serve)

    p = sub.add_parser("chat", help="connect to a relay and chat (default: your saved relay)")
    p.add_argument("host", nargs="?", type=relay_name, help="a relay other than your saved one")
    p.add_argument("--port", type=port_number)
    security = p.add_mutually_exclusive_group()  # TLS in any case, unless --no-tls
    security.add_argument("--fingerprint", type=fingerprint_arg,
                          help="the relay's certificate fingerprint, as 'chatty serve' prints it "
                               "(without: a certificate authority must vouch for its certificate)")
    security.add_argument("--tls-ca", help="trust only this certificate (PEM)")
    security.add_argument("--no-tls", action="store_true", help="connect without TLS")
    security.add_argument("--tls", action="store_true", help=argparse.SUPPRESS)  # the default; kept for old scripts
    p.add_argument("--max-file-size", type=megabytes, default=MAX_FILE_SIZE // 2**20, metavar="MB",
                   help=f"the largest file you send or accept (default: {MAX_FILE_SIZE // 2**20} MB)")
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
    if not hasattr(args, "func"):
        parser.print_help()
        return 2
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
