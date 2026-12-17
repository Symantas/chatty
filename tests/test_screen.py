"""The chat screen: styled lines, the plain screen for pipes and scripts, and
the rich screen that keeps what you type intact while messages arrive."""

import asyncio
import io

import pyte
import pytest
from prompt_toolkit.data_structures import Size
from prompt_toolkit.input import create_pipe_input
from prompt_toolkit.output.vt100 import Vt100_Output

from chatty import cli
from chatty.screen import Line, PlainScreen, RichScreen, notice

WAIT = 5  # seconds; an upper bound, not a sleep


# --- styled lines ------------------------------------------------------------------

def test_a_line_is_its_text_and_knows_the_style_of_each_part():
    line = Line(("sender", "bob"), ("", ": hi"))
    assert line == "bob: hi" and isinstance(line, str)
    assert line.parts == (("sender", "bob"), ("", ": hi"))
    assert str(line) == "bob: hi" and type(str(line)) is str


def test_notices_and_warnings_look_different():
    assert notice("bob is not online") == "* bob is not online"
    assert notice("bob is not online").parts == (("notice", "* bob is not online"),)
    assert notice("WARNING: invalid handshake").parts == (("warning", "* WARNING: invalid handshake"),)


def styles_of(line):
    return [style for style, _ in line.parts]


def test_message_text_never_chooses_a_style():
    # Whatever a friend writes is shown as unstyled text: only Chatty's own
    # formatting (time, names, labels) is coloured.
    lines = []
    listener = cli.TerminalListener(lines.append, clock=lambda: "12:00", groups=lambda: {"friends": ["bob"]})
    listener.on_message("bob", "class:warning <b>WARNING</b> [ansired]", "friends")
    listener.on_notice("WARNING: 1 message(s) from bob are missing")
    message, warning = lines
    assert message == "[12:00] [friends] bob: class:warning <b>WARNING</b> [ansired]"
    assert message.parts[-1] == ("", ": class:warning <b>WARNING</b> [ansired]")
    assert styles_of(message) == ["time", "group", "sender", ""]
    assert styles_of(warning) == ["warning"]


def test_an_unconfirmed_group_label_is_shown_as_a_warning():
    lines = []
    listener = cli.TerminalListener(lines.append, clock=lambda: "12:00", groups=lambda: {})
    listener.on_message("carol", "send money", "family")
    assert lines[0].parts[1] == ("warning", "[family (unconfirmed)] ")


def test_shell_notices_are_styled_as_notices(alice_shell):
    shell, out = alice_shell
    asyncio.run(shell.handle_line("/bogus"))
    assert out[-1] == "* unknown command; type /help" and styles_of(out[-1]) == ["notice"]


@pytest.fixture
def alice_shell(tmp_path):
    from chatty.crypto import Identity
    from chatty.keystore import KeyStore

    store = KeyStore(tmp_path / "home")
    store.create("alice", b"correct horse battery")
    store.add_contact("bob", Identity.generate().public)
    store.create_group("friends", ["bob"])
    out = []
    return cli.ChatShell(None, store, out.append), out


def test_the_prompt_says_who_you_are_talking_to(alice_shell):
    shell, _ = alice_shell
    assert shell.prompt() == "> "
    asyncio.run(shell.handle_line("/to bob"))
    assert shell.prompt() == "to bob> "
    asyncio.run(shell.handle_line("/to friends"))
    assert shell.prompt() == "to [friends]> "


# --- the plain screen: pipes, scripts and tests, exactly as before -----------------------

def test_the_plain_screen_prints_plain_text_and_reads_lines(capsys):
    async def scenario():
        queue = asyncio.Queue()
        for item in ("hi\n", "/quit\n", None):
            queue.put_nowait(item)
        screen = PlainScreen(lambda: queue)
        screen.show(notice("WARNING: careful"))
        screen.show("  plain")
        return [await screen.read_line("to bob> ") for _ in range(3)]

    assert asyncio.run(scenario()) == ["hi\n", "/quit\n", None]
    assert capsys.readouterr().out == "* WARNING: careful\n  plain\n"  # no colours, no prompt


class Tty(io.StringIO):
    def __init__(self, tty):
        super().__init__()
        self._tty = tty

    def isatty(self):
        return self._tty


@pytest.mark.parametrize("stdin, stdout, term, rich", [
    (True, True, "xterm-256color", True),
    (False, True, "xterm", False),  # piped input, e.g. a script
    (True, False, "xterm", False),  # output to a file or pipe
    (True, True, "dumb", False),  # a terminal that cannot move the cursor
])
def test_the_app_and_the_rich_screen_are_only_for_a_person_at_a_terminal(monkeypatch, stdin, stdout, term, rich):
    monkeypatch.setattr(cli.sys, "stdin", Tty(stdin))
    monkeypatch.setattr(cli.sys, "stdout", Tty(stdout))
    monkeypatch.setenv("TERM", term)
    monkeypatch.setattr(cli, "RichScreen", lambda: "rich")
    monkeypatch.setattr(cli, "ChatApp", lambda title: "app")
    screen = cli.open_screen()
    assert screen == "app" if rich else isinstance(screen, PlainScreen)
    screen = cli.open_screen(simple=True)  # chatty chat --simple
    assert screen == "rich" if rich else isinstance(screen, PlainScreen)


# --- the rich screen -----------------------------------------------------------------

class Terminal(io.StringIO):
    encoding = "utf-8"

    def isatty(self):
        return True


@pytest.fixture
def rich():
    """A RichScreen typed into through a pipe, drawing into a string."""
    with create_pipe_input() as keyboard:
        drawn = Terminal()
        output = Vt100_Output(drawn, lambda: Size(rows=24, columns=80), term="xterm", enable_cpr=False)
        yield RichScreen(input=keyboard, output=output), keyboard, drawn


async def drawn_after(drawn, start, text):
    """Wait until ``text`` is drawn after position ``start``; returns where it ends."""
    async def poll():
        while (found := drawn.getvalue().find(text, start)) < 0:
            await asyncio.sleep(0.01)
        return found + len(text)

    return await asyncio.wait_for(poll(), WAIT)


def test_what_you_type_survives_incoming_messages(rich):
    screen, keyboard, drawn = rich

    async def scenario():
        reading = asyncio.create_task(screen.read_line("to bob> "))
        keyboard.send_text("hello wor")
        typed = await drawn_after(drawn, 0, "hello wor")
        screen.show(Line(("sender", "bob"), ("", ": incoming!")))
        shown = await drawn_after(drawn, typed, "incoming!")
        # The half-typed line is drawn again, whole, below the message...
        await drawn_after(drawn, shown, "to bob> \x1b[0;32mhello wor")
        keyboard.send_text("ld\r")
        # ...and what was typed arrives unbroken.
        return await asyncio.wait_for(reading, WAIT)

    assert asyncio.run(scenario()) == "hello world"
    screen_text = drawn.getvalue()
    before = screen_text[:screen_text.index("incoming!")]
    assert "\x1b[J" in before[before.rindex("hello wor"):]  # the typed line was erased first


def test_the_rich_screen_colours_only_chatty_s_own_formatting(rich):
    screen, _, drawn = rich
    screen.show(Line(("sender", "bob"), ("", ": \x1b[2J\x1b]0;pwned\x07 hi")))
    text = drawn.getvalue()
    assert "bob" in text and "\x1b[2J" not in text and "\x1b]0" not in text  # escapes are defused
    assert "?[2J" in text


@pytest.mark.parametrize("key", ["\x04", "\x03"])  # Ctrl-D, Ctrl-C
def test_ctrl_d_and_ctrl_c_end_the_chat(rich, key):
    screen, keyboard, _ = rich

    async def scenario():
        reading = asyncio.create_task(screen.read_line("> "))
        keyboard.send_text(key)
        return await asyncio.wait_for(reading, WAIT)

    assert asyncio.run(scenario()) is None


def on_screen(drawn):
    """What a terminal shows after all that was drawn: its lines, without trailing spaces."""
    terminal = pyte.Screen(80, 24)
    pyte.Stream(terminal).feed(drawn.getvalue())
    return [line.rstrip() for line in terminal.display]


def test_help_in_the_chat_stays_on_the_screen(rich, alice_shell):
    # Typed as a command, answered between one prompt and the next: every
    # line must be there, and stay there once the next prompt is drawn.
    screen, keyboard, drawn = rich
    shell, _ = alice_shell
    shell.out = screen.show

    async def scenario():
        connection = asyncio.get_running_loop().create_future()  # stays open
        chatting = asyncio.create_task(cli.converse(screen, shell, connection))
        prompt = await drawn_after(drawn, 0, ">")
        keyboard.send_text("/help\r")
        helped = await drawn_after(drawn, prompt, "leave")  # the end of the help
        await drawn_after(drawn, helped, ">")  # the next prompt
        shown = on_screen(drawn)
        keyboard.send_text("/quit\r")
        await asyncio.wait_for(chatting, WAIT)
        return shown

    shown = asyncio.run(scenario())
    help_lines = cli.ChatShell.HELP.splitlines()
    start = shown.index("> /help") + 1
    assert shown[start:start + len(help_lines)] == [line.rstrip() for line in help_lines]
    assert shown[start + len(help_lines)] == ">"  # the next prompt, below it
