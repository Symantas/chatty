"""The full-screen chat app, and the chat commands it makes easy: drawn into a
string through prompt_toolkit's pipe input, read back with pyte."""

import asyncio
import io

import pyte
import pytest
from prompt_toolkit.data_structures import Size
from prompt_toolkit.document import Document
from prompt_toolkit.input import create_pipe_input
from prompt_toolkit.output.vt100 import Vt100_Output

from chatty import cli
from chatty.app import ChatApp, ChatCompleter
from chatty.chats import DirectChat, GroupChat
from chatty.client import ChattyClient
from chatty.crypto import Identity
from chatty.invite import Invite
from chatty.keystore import KeyStore, Relay
from chatty.screen import Line, notice

PW = b"correct horse battery"
WAIT = 5  # seconds; an upper bound, not a sleep
ROWS, COLUMNS = 20, 90


class FakeClient:
    def __init__(self):
        self.sent = []

    async def send(self, conversation, text):
        self.sent.append((conversation.recipients(), conversation.group, text))


@pytest.fixture
def store(tmp_path):
    store = KeyStore(tmp_path / "home")
    store.create("alice", PW)
    for name in ("bob", "carol"):
        store.add_contact(name, Identity.generate().public)
    store.create_group("friends", ["bob", "carol"])
    return store


class Terminal(io.StringIO):
    encoding = "utf-8"

    def isatty(self):
        return True


@pytest.fixture
def running(store):
    """An app typed into through a pipe, with a chat attached: (app, shell, keyboard, screen lines)."""
    with create_pipe_input() as keyboard:
        drawn = Terminal()
        output = Vt100_Output(drawn, lambda: Size(rows=ROWS, columns=COLUMNS), term="xterm", enable_cpr=False)
        app = ChatApp(title="Chatty · alice", input=keyboard, output=output)
        shell = cli.ChatShell(FakeClient(), store, app.show, ask=app.read_line, echo=True, clock=lambda: "20:14")
        app.attach(shell)
        app.connection = "connected"

        def screen():
            terminal = pyte.Screen(COLUMNS, ROWS)
            pyte.Stream(terminal).feed(drawn.getvalue())
            return [line.rstrip() for line in terminal.display]

        yield app, shell, keyboard, screen


async def shown(screen, text):
    """Wait until ``text`` is on the screen; returns its lines."""
    async def poll():
        while True:
            lines = screen()
            if any(text in line for line in lines):
                return lines
            await asyncio.sleep(0.01)

    try:
        return await asyncio.wait_for(poll(), WAIT)
    except asyncio.TimeoutError:
        pytest.fail(f"{text!r} not shown; the screen shows:\n" + "\n".join(screen()))


def chatting(app, shell):
    connection = asyncio.get_running_loop().create_future()  # stays open
    return asyncio.create_task(cli.converse(app, shell, connection))


def test_messages_go_to_their_own_chat_and_wait_there_as_unread(running):
    app, shell, keyboard, screen = running
    listener = cli.TerminalListener(app.show, clock=lambda: "20:14", groups=shell.store.groups)

    async def scenario():
        chat = chatting(app, shell)
        keyboard.send_text("/to bob\r")
        await shown(screen, "to bob>")
        listener.on_message("bob", "pizza at 8?", None)
        listener.on_message("carol", "I'm in", "friends")
        listener.on_message("carol", "psst", None)
        lines = await shown(screen, "new: #friends (1), carol (1)")
        assert any("bob: pizza at 8?" in line for line in lines)
        assert not any("I'm in" in line or "psst" in line for line in lines)  # not in bob's chat
        assert any(line.strip().startswith("carol  1") for line in lines)
        assert any(line.strip().startswith("#friends  1") for line in lines)

        keyboard.send_text("\x0e")  # Ctrl-N: carol, the next chat
        lines = await shown(screen, "to carol>")
        assert any("carol: psst" in line for line in lines) and not any("pizza" in line for line in lines)
        assert not any(line.strip().startswith("carol  1") for line in lines)  # read now
        keyboard.send_text("\x0e")
        lines = await shown(screen, "to [friends]>")
        assert any("[friends] carol: I'm in" in line for line in lines)
        assert any("Enter send" in line for line in lines)  # nothing unread: the keys again

        keyboard.send_text("\x10\x10")  # Ctrl-P twice: back to bob
        await shown(screen, "to bob>")
        keyboard.send_text("\x11")  # Ctrl-Q
        await asyncio.wait_for(chat, WAIT)
        await app.close()

    asyncio.run(scenario())


def test_what_you_send_is_shown_in_the_chat_it_went_to(running):
    app, shell, keyboard, screen = running

    async def scenario():
        chat = chatting(app, shell)
        keyboard.send_text("/to friends\r")
        await shown(screen, "to [friends]>")
        keyboard.send_text("hi all\r")
        await shown(screen, "[20:14] [friends] you: hi all")
        keyboard.send_text("/msg bob just you\r")  # into bob's chat, not this one
        await asyncio.sleep(0.1)
        assert not any("just you" in line for line in screen())
        keyboard.send_text("/to bob\r")
        await shown(screen, "[20:14] you: just you")
        keyboard.send_text("\x04")  # Ctrl-D on an empty line leaves
        await asyncio.wait_for(chat, WAIT)
        await app.close()

    asyncio.run(scenario())
    assert shell.client.sent == [(["bob", "carol"], "friends", "hi all"), (["bob"], None, "just you")]


def test_notices_show_where_you_look_and_home_keeps_them_all(running):
    app, shell, keyboard, screen = running

    async def scenario():
        chat = chatting(app, shell)
        keyboard.send_text("/to bob\r")
        await shown(screen, "to bob>")
        app.show(notice("WARNING: 2 message(s) from bob are missing"))
        lines = await shown(screen, "* WARNING: 2 message(s) from bob are missing")
        assert lines[-1].strip().startswith("* WARNING")  # also in the status bar until you move on
        keyboard.send_text("\x10")  # Ctrl-P: Home
        lines = await shown(screen, "▸ Home")
        assert any(line.endswith("* WARNING: 2 message(s) from bob are missing") for line in lines[:-1])
        keyboard.send_text("\x11")
        await asyncio.wait_for(chat, WAIT)
        await app.close()

    asyncio.run(scenario())


def test_a_friend_cannot_colour_or_move_anything_on_the_screen(running):
    app, shell, keyboard, screen = running
    listener = cli.TerminalListener(app.show, clock=lambda: "20:14", groups=shell.store.groups)

    async def scenario():
        chat = chatting(app, shell)
        keyboard.send_text("/to bob\r")
        await shown(screen, "to bob>")
        listener.on_message("bob", "\x1b[2J\x1b]0;pwned\x07 class:warning", None)
        lines = await shown(screen, "class:warning")
        assert any("bob: ^[[2J^[]0;pwned^G class:warning" in line for line in lines)
        keyboard.send_text("\x11")
        await asyncio.wait_for(chat, WAIT)
        await app.close()

    asyncio.run(scenario())


def test_page_up_reads_back_and_new_lines_do_not_move_you(running):
    app, shell, keyboard, screen = running

    async def scenario():
        chat = chatting(app, shell)
        keyboard.send_text("/to bob\r")
        await shown(screen, "to bob>")
        for number in range(60):
            app.show(Line(("", f"line {number}"), chat="bob", incoming=True))
        await shown(screen, "line 59")
        keyboard.send_text("\x1b[5~")  # Page Up
        lines = await shown(screen, "reading back")
        assert not any("line 59" in line for line in lines)
        app.show(Line(("", "line 60"), chat="bob", incoming=True))
        await asyncio.sleep(0.1)
        assert screen()[1:-3] == lines[1:-3]  # where you read stays put
        keyboard.send_text("\x1b[6~" * 10)  # Page Down, back to the newest
        await shown(screen, "line 60")
        keyboard.send_text("\x11")
        await asyncio.wait_for(chat, WAIT)
        await app.close()

    asyncio.run(scenario())


def test_adding_a_friend_in_the_app_asks_about_the_safety_number(running):
    app, shell, keyboard, screen = running
    dave = Identity.generate().public

    async def scenario():
        chat = chatting(app, shell)
        keyboard.send_text(f"/add {Invite('dave', dave, None).encode()}\r")
        lines = await shown(screen, "yes or no>")
        assert any(dave.fingerprint in line for line in lines)
        keyboard.send_text("yes\r")
        lines = await shown(screen, "to dave>")  # your first contact: their chat opens
        assert any("▸ dave" in line for line in lines)  # in the list of chats at once
        assert any("added dave" in line for line in lines)
        keyboard.send_text("\x11")
        await asyncio.wait_for(chat, WAIT)
        await app.close()

    asyncio.run(scenario())
    assert shell.store.contact("dave") == dave


def test_quitting_while_asked_a_question_leaves_without_adding(running):
    app, shell, keyboard, screen = running
    dave = Identity.generate().public

    async def scenario():
        chat = chatting(app, shell)
        keyboard.send_text(f"/add {Invite('dave', dave, None).encode()}\r")
        await shown(screen, "yes or no>")
        keyboard.send_text("\x11")
        await asyncio.wait_for(chat, WAIT)  # the chat is over, not waiting for another line
        await app.close()

    asyncio.run(scenario())
    assert shell.store.contact("dave") is None


def test_the_app_waits_for_you_when_the_relay_hangs_up(running):
    app, shell, keyboard, screen = running

    async def scenario():
        connection = asyncio.get_running_loop().create_future()
        chat = asyncio.create_task(cli.converse(app, shell, connection))
        await shown(screen, ">")
        app.show(notice("disconnected from the server"))
        connection.set_result(None)
        lines = await shown(screen, "press Enter to leave")
        assert "disconnected" in lines[0]
        assert not chat.done()
        keyboard.send_text("\r")
        await asyncio.wait_for(chat, WAIT)
        await app.close()

    asyncio.run(scenario())


# --- Tab ---------------------------------------------------------------------------------

def completions(shell, text):
    completer = ChatCompleter(lambda: shell)
    return [c.text for c in completer.get_completions(Document(text), None)]


def test_tab_completes_commands_and_the_names_they_take(store):
    shell = cli.ChatShell(FakeClient(), store, [].append)
    assert completions(shell, "/ve") == ["/verify "]
    assert set(completions(shell, "/")) >= {"/to ", "/add ", "/invite ", "/send ", "/quit "}
    assert completions(shell, "/to ") == ["bob ", "carol ", "friends "]
    assert completions(shell, "/msg c") == ["carol "]
    assert completions(shell, "/msg f") == ["friends "]  # a contact or a group
    assert completions(shell, "/groupadd ") == ["friends "]
    shell.requests = {"dave": None}  # asking to join the relay in this chat
    assert completions(shell, "/accept ") == ["dave "]
    assert completions(shell, "/newgroup pals b") == ["bob "]
    assert completions(shell, "hello /t") == []  # a message is not completed
    assert completions(shell, "/add chatty1.") == []


def test_tab_completes_a_file_to_send(store, tmp_path):
    (tmp_path / "holiday.jpg").write_bytes(b"x")
    shell = cli.ChatShell(FakeClient(), store, [].append)
    assert completions(shell, f"/send bob {tmp_path}/hol") == ["iday.jpg"]


# --- the chat's commands for friends, on any screen ---------------------------------------------

def answering(*replies):
    """An ``ask`` that answers in order (None: you left instead); records the questions."""
    replies, asked = list(replies), []

    async def ask(prompt):
        asked.append(prompt)
        return replies.pop(0)

    return ask, asked


@pytest.fixture
def shell(store):
    out = []
    return cli.ChatShell(FakeClient(), store, out.append), out


def run(shell, *lines):
    return [asyncio.run(shell.handle_line(line)) for line in lines]


def test_add_in_the_chat_after_comparing_safety_numbers(shell):
    sh, out = shell
    sh.ask, asked = answering("yes")
    dave = Identity.generate().public
    assert run(sh, f"/add {Invite('dave', dave, None).encode()}") == [True]
    assert sh.store.contact("dave") == dave
    text = "\n".join(out)
    assert dave.fingerprint in text and sh.store.public_key.fingerprint in text
    assert "read both numbers aloud" in text and len(asked) == 1


@pytest.mark.parametrize("reply", ["no", "", "maybe"])
def test_add_in_the_chat_adds_nobody_without_a_yes(shell, reply):
    sh, out = shell
    sh.ask, _ = answering(reply)
    assert run(sh, f"/add {Invite('dave', Identity.generate().public, None).encode()}") == [True]
    assert sh.store.contact("dave") is None and "dave not added" in out[-1]


def test_add_in_the_chat_refuses_bad_codes_and_says_why(shell):
    sh, out = shell
    sh.ask, asked = answering()
    run(sh, "/add", "/add chatty1.nonsense", f"/add {Invite('alice', sh.store.public_key, None).encode()}")
    assert "usage" in out[0] and "not added" in out[1] and asked == []  # nothing to ask about
    assert sh.store.contact("alice") is None and "your own invite code" in out[-1]


def test_add_in_the_chat_says_when_you_have_them_already(shell):
    sh, out = shell
    sh.ask, asked = answering()
    run(sh, f"/add {Invite('bob', sh.store.contact('bob'), None).encode()}")
    assert "a contact already" in out[-1] and asked == []


def test_add_in_the_chat_refuses_a_different_key_for_a_contact(shell):
    sh, out = shell
    sh.ask, asked = answering()
    bob = sh.store.contact("bob")
    run(sh, f"/add {Invite('bob', Identity.generate().public, None).encode()}")
    assert sh.store.contact("bob") == bob and "DIFFERENT key" in out[-1] and asked == []


def test_add_in_the_chat_never_switches_your_relay(shell):
    sh, out = shell
    mine, theirs = Relay("relay.example.org", 7878, bytes(32)), Relay("other.example.org", 7878, bytes(range(32)))
    sh.store.set_relay(mine)
    sh.ask, _ = answering("yes")
    run(sh, f"/add {Invite('dave', Identity.generate().public, theirs).encode()}")
    assert sh.store.relay() == mine and cli.relay_command(theirs) in out[-1]


def test_add_in_the_chat_learns_a_relay_when_you_have_none(shell):
    sh, _ = shell
    relay = Relay("relay.example.org", 7878, bytes(32))
    sh.ask, _ = answering("y")
    run(sh, f"/add {Invite('dave', Identity.generate().public, relay).encode()}")
    assert sh.store.relay() == relay


def test_without_a_way_to_ask_the_chat_says_where_to_add(shell):
    sh, out = shell  # no ask: a chat that cannot ask questions
    run(sh, f"/add {Invite('dave', Identity.generate().public, None).encode()}", "/remove bob")
    assert "chatty add" in out[0] and "chatty remove-contact bob" in out[1]
    assert sh.store.contact("dave") is None and sh.store.contact("bob") is not None


def test_leaving_instead_of_answering_ends_the_chat(shell):
    sh, _ = shell
    sh.ask, _ = answering(None)
    assert run(sh, f"/add {Invite('dave', Identity.generate().public, None).encode()}") == [False]
    sh.ask, _ = answering(None)
    assert run(sh, "/remove bob") == [False] and sh.store.contact("bob") is not None


def test_invite_in_the_chat(shell):
    sh, out = shell
    relay = Relay("relay.example.org", 7878, bytes(32))
    sh.store.set_relay(relay)
    run(sh, "/invite")
    [code] = [line for line in out if line.startswith("chatty1.")]
    assert Invite.decode(code) == Invite("alice", sh.store.public_key, relay)
    assert any(sh.store.public_key.fingerprint in line for line in out)


def test_remove_in_the_chat(shell):
    sh, out = shell
    sh.open(DirectChat("bob"))
    sh.ask, asked = answering("no", "yes")
    run(sh, "/remove bob")
    assert sh.store.contact("bob") is not None and "kept bob" in out[-1]
    run(sh, "/remove bob")
    assert sh.store.contact("bob") is None and sh.current is None
    assert sh.store.group("friends") == ["carol"]
    run(sh, "/remove nobody", "/remove")
    assert "unknown contact" in out[-2] and "usage" in out[-1]


def test_remove_a_group_member_while_talking_to_the_group(shell):
    sh, _ = shell
    sh.open(GroupChat("friends", ["bob", "carol"]))
    sh.ask, _ = answering("yes")
    run(sh, "/remove bob", "hi")
    assert sh.client.sent == [(["carol"], "friends", "hi")]  # bob is not sent to anymore


def test_groups_in_the_chat(shell):
    sh, out = shell
    run(sh, "/newgroup pals bob", "/groupadd pals carol")
    assert sh.store.group("pals") == ["bob", "carol"]
    run(sh, "/newgroup", "/newgroup solo", "/newgroup x nobody", "/groupadd", "/groupadd nogroup bob")
    assert sum("usage" in line for line in out) == 3
    assert any("not verified contacts: nobody" in line for line in out)
    assert "no group named" in out[-1]


def test_adding_to_the_group_you_talk_to_sends_to_the_new_member(shell):
    sh, _ = shell
    sh.store.create_group("pals", ["bob"])
    run(sh, "/to pals", "/groupadd pals carol", "hi")
    assert sh.client.sent == [(["bob", "carol"], "pals", "hi")]


def test_commands_are_not_case_sensitive(shell):
    sh, _ = shell
    run(sh, "/TO bob", "hi")
    assert sh.client.sent == [(["bob"], None, "hi")]


def test_the_list_of_chats_fails_closed(shell, tmp_path):
    sh, _ = shell
    assert [(type(c), c.name) for c in sh.conversations()] == [
        (DirectChat, "bob"), (DirectChat, "carol"), (GroupChat, "friends")]
    sh.open(GroupChat("friends", ["bob"]))  # as listed earlier: opened as it is now
    assert sh.current.recipients() == ["bob", "carol"]
    (tmp_path / "home" / "store.json").write_text("{}")  # tampered with
    assert sh.conversations() == [] and sh.completions()[1:] == ([], [])
    sh.open(DirectChat("bob"))
    assert sh.current is None


# --- connecting to your own relay on this computer ----------------------------------------

def test_another_name_for_the_relay_needs_its_certificate_pinned(store):
    client = ChattyClient("alice", Identity.generate(), {}, cli.TerminalListener([].append))
    with pytest.raises(ValueError, match="pinned"):
        asyncio.run(client.connect("127.0.0.1", 1, name="relay.example.org"))


@pytest.mark.parametrize("host, found", [
    ("84.15.1.2", True), ("192.168.1.20", True),  # what 'chatty host' saves
    ("127.0.0.1", False), ("relay.example.org", False),  # names given to 'chatty serve --name'
])
def test_only_an_address_chatty_found_is_looked_for_again(host, found):
    assert cli.found_by_itself(Relay(host, 7878, bytes(32))) is found


# --- the menu: Enter on an empty line, then arrows and Enter ---------------------------

DOWN, UP, ESC = "\x1b[B", "\x1b[A", "\x1b"


async def menu_open(app, title):
    """Wait for the menu called ``title``; returns its labels."""
    async def poll():
        while app._menu is None or app._menu.title != title:
            await asyncio.sleep(0.01)
        return [label for label, _ in app._menu.choices]

    try:
        return await asyncio.wait_for(poll(), WAIT)
    except asyncio.TimeoutError:
        pytest.fail(f"no menu {title!r}; open: {app._menu}")


async def pick(app, keyboard, title, label):
    """In the menu ``title``, go down to ``label`` and press Enter, as a person would."""
    labels = await menu_open(app, title)
    keyboard.send_text(DOWN * labels.index(label) + "\r")
    while app._menu is not None and app._menu.title == title:
        await asyncio.sleep(0.01)


def test_enter_on_an_empty_line_opens_a_menu_of_everything(running):
    app, shell, keyboard, screen = running

    async def scenario():
        chat = chatting(app, shell)
        await shown(screen, "Enter on an empty line: menu")  # said where you look for keys
        keyboard.send_text("\r")
        labels = await menu_open(app, "Chatty")
        lines = await shown(screen, "▸ Talk to...")  # drawn, the first one chosen
        assert any("↑/↓ choose · Enter pick · Esc close" in line for line in lines)
        assert labels[-1] == "Quit Chatty" and "Add a friend (paste their invite code)" in labels
        keyboard.send_text(UP)  # around the end: Quit
        await shown(screen, "▸ Quit Chatty")
        keyboard.send_text(ESC)
        while app._menu is not None:
            await asyncio.sleep(0.01)

        keyboard.send_text("\r")
        await pick(app, keyboard, "Chatty", "Show my invite code and safety number")
        await shown(screen, "chatty1.")
        assert shell.client.sent == []  # Enter on an empty line never sends anything

        keyboard.send_text("\r")
        await pick(app, keyboard, "Chatty", "Talk to...")
        await pick(app, keyboard, "Talk to", "carol")
        await shown(screen, "to carol>")
        keyboard.send_text("hi\r")
        await shown(screen, "you: hi")
        assert shell.client.sent == [(["carol"], None, "hi")]

        keyboard.send_text("\r")
        await menu_open(app, "Chatty")
        keyboard.send_text("x")  # typing a message instead closes the menu
        while app._menu is not None:
            await asyncio.sleep(0.01)
        keyboard.send_text("\x11")
        await asyncio.wait_for(chat, WAIT)
        await app.close()

    asyncio.run(scenario())


def test_adding_a_friend_from_the_menu_and_enter_alone_never_agrees(running):
    app, shell, keyboard, screen = running
    dave = Identity.generate().public
    code = Invite("dave", dave, None).encode()

    async def scenario():
        chat = chatting(app, shell)
        for answer in ("No", "Yes"):
            keyboard.send_text("\r")
            await pick(app, keyboard, "Chatty", "Add a friend (paste their invite code)")
            await shown(screen, "paste your friend's invite code")
            assert app.buffer.text == "/add "  # started for you: just paste
            keyboard.send_text(code + "\r")
            labels = await menu_open(app, "Do they match what dave reads to you? (yes/no)")
            assert labels == ["No", "Yes"]  # "No" chosen at first
            if answer == "No":
                keyboard.send_text("\r")  # Enter alone
                await shown(screen, "dave not added")
                assert shell.store.contact("dave") is None
            else:
                await pick(app, keyboard, "Do they match what dave reads to you? (yes/no)", "Yes")
                await shown(screen, "added dave")
        keyboard.send_text("\x11")
        await asyncio.wait_for(chat, WAIT)
        await app.close()

    asyncio.run(scenario())
    assert shell.store.contact("dave") == dave


def test_letting_a_friend_in_and_removing_one_from_the_menu(running):
    app, shell, keyboard, screen = running
    dave = Identity.generate().public
    shell.requests = {"dave": dave}  # dave asked to join the relay in this chat

    async def scenario():
        chat = chatting(app, shell)
        keyboard.send_text("\r")
        labels = await menu_open(app, "Chatty")
        assert labels[0] == "Let dave in (asks to join your relay)"  # first: someone is waiting
        await pick(app, keyboard, "Chatty", labels[0])
        lines = await shown(screen, dave.fingerprint)  # the numbers to compare, under the question
        assert any("Do they match what dave reads to you?" in line for line in lines)
        await pick(app, keyboard, "Do they match what dave reads to you? (yes/no)", "Yes")
        await shown(screen, "added dave")
        assert shell.store.contact("dave") == dave and shell.requests == {}

        keyboard.send_text("\r")
        await pick(app, keyboard, "Chatty", "Remove a contact...")
        await pick(app, keyboard, "Remove which contact?", "carol")
        question = await menu_open(app, "Remove carol? Nothing more is sent to or accepted from them, and "
                                        "they can no longer log in to a relay you run. (yes/no)")
        assert question == ["No", "Yes"]
        await pick(app, keyboard, app._menu.title, "Yes")
        await shown(screen, "removed carol")
        assert shell.store.contact("carol") is None
        keyboard.send_text("\x11")
        await asyncio.wait_for(chat, WAIT)
        await app.close()

    asyncio.run(scenario())


def test_adding_to_a_group_from_the_menu_offers_only_who_is_not_in_it(running, store):
    app, shell, keyboard, screen = running
    store.add_contact("dave", Identity.generate().public)

    async def scenario():
        chat = chatting(app, shell)
        keyboard.send_text("\r")
        await pick(app, keyboard, "Chatty", "Add someone to a group...")
        await pick(app, keyboard, "Add to which group?", "#friends")
        assert await menu_open(app, "Add who to #friends?") == ["dave"]
        keyboard.send_text("\r")
        await shown(screen, "added dave to friends")
        keyboard.send_text("\x11")
        await asyncio.wait_for(chat, WAIT)
        await app.close()

    asyncio.run(scenario())
    assert store.group("friends") == ["bob", "carol", "dave"]
