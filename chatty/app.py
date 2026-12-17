"""The chat app: a full-screen window for a person at a terminal.

::

     Chatty · alice · relay 84.15.1.2:7878 (on this computer) · connected
     Chats        │ [20:14] bob: pizza at 8?
     ▸ Home       │ [20:15] you: see you there
       bob        │
       carol    2 │
       #friends   │
    ──────────────┴─────────────────────────────────────────────────────
     to bob> _
     Enter send · Tab complete · Ctrl-N/P next chat · F1 help · Ctrl-Q quit

On the left, the chats: Home (your invite code, and every notice), each
contact and each group, with the number of messages you have not seen. On the
right, the chat you have open. Enter on an empty line opens the menu: all
Chatty does, picked with the arrow keys, so there are no commands to remember
(each choice runs a chat command, so it is checked exactly as typed ones are).
A yes-or-no question offers its two answers the same way, "No" first. Each chat keeps its own lines, in memory only:
like the rest of Chatty, nothing you read or write is saved to disk.

It is a ``Screen``, so the chat itself (``cli.ChatShell``) is the same as on
the simple screens: what you type is handed to it line by line, and what it
and your friends have to say is shown with ``show``. The app only adds where
each line goes, the list of chats, and the keys to move between them.

Security is as on the other screens: what a friend writes is plain text
(``protocol.Text`` refused control characters already), and only Chatty's
own formatting has colours. Mouse support stays off, so your terminal's own
selection works for copying an invite code or a safety number.
"""

from __future__ import annotations

import asyncio
import contextlib
import dataclasses
from collections import Counter
from collections.abc import Callable, Iterable
from typing import TYPE_CHECKING

from prompt_toolkit.application import Application
from prompt_toolkit.buffer import Buffer
from prompt_toolkit.completion import CompleteEvent, Completer, Completion, PathCompleter
from prompt_toolkit.data_structures import Point
from prompt_toolkit.document import Document
from prompt_toolkit.filters import Condition
from prompt_toolkit.formatted_text import StyleAndTextTuples
from prompt_toolkit.history import InMemoryHistory
from prompt_toolkit.key_binding import KeyBindings, KeyPressEvent
from prompt_toolkit.layout import (
    ConditionalContainer,
    Float,
    FloatContainer,
    FormattedTextControl,
    HSplit,
    Layout,
    VSplit,
    Window,
)
from prompt_toolkit.layout.controls import BufferControl
from prompt_toolkit.layout.dimension import Dimension
from prompt_toolkit.layout.menus import CompletionsMenu
from prompt_toolkit.lexers import SimpleLexer
from prompt_toolkit.styles import Style
from prompt_toolkit.widgets import Frame

from .screen import STYLES, YES_OR_NO, Line, Screen, chat_key, notice

if TYPE_CHECKING:
    from .chats import Conversation

HOME = "Home"
KEEP_LINES = 2000  # per chat: the oldest go first (memory only, never on disk)
REFRESH_SECONDS = 3.0  # how often the list of chats is read again (changes made in another terminal)

APP_STYLES = {
    **STYLES,
    "header": "reverse",
    "header.ok": "reverse bold",
    "header.bad": "reverse bold ansired",
    "status": "reverse",
    "status.alert": "reverse bold ansiyellow",
    "chats.title": "bold",
    "chats.open": "reverse bold",
    "chats.unread": "bold ansiyellow",
    "rule": "ansibrightblack",
    "menu": "",
    "menu.title": "bold",
    "menu.chosen": "reverse bold",
}

KEYS = "Enter send · Enter on an empty line: menu · Ctrl-N/Ctrl-P next chat · PgUp/PgDn scroll · Ctrl-Q quit"
MENU_KEYS = "↑/↓ choose · Enter pick · Esc close"


@dataclasses.dataclass
class Menu:
    """A list to pick from: each choice is a label, and what picking it does."""

    title: str
    choices: list[tuple[str, Callable[[], None]]]
    chosen: int = 0


class ChatList:
    """What the app needs from the chat (``cli.ChatShell``): the chats there
    are, which one is open, and opening another."""

    current: Conversation | None

    def prompt(self) -> str:
        """Who what you type goes to, as the prompt says it."""
        raise NotImplementedError

    def conversations(self) -> list[Conversation]:
        raise NotImplementedError

    def open(self, conversation: Conversation | None) -> None:
        raise NotImplementedError

    def completions(self) -> tuple[list[str], list[str], list[str]]:
        """Commands, contacts and groups, for Tab."""
        raise NotImplementedError


def key_of(conversation: Conversation | None) -> str | None:
    if conversation is None:
        return None
    return chat_key(conversation.name, group=conversation.group is not None)


class ChatCompleter(Completer):
    """Tab completes commands, then the names they take, and file paths after /send."""

    MEMBERS = {"/newgroup", "/groupadd"}  # contacts after the group name

    def __init__(self, chats: Callable[[], ChatList | None]):
        self._chats = chats
        self._paths = PathCompleter(expanduser=True)

    def get_completions(self, document: Document, complete_event: CompleteEvent) -> Iterable[Completion]:
        chats = self._chats()
        text = document.text_before_cursor
        if chats is None or not text.startswith("/"):
            return
        commands, contacts, groups = chats.completions()
        words = text.split(" ")
        word = words[-1]
        if len(words) == 1:
            for command in commands:
                if command.startswith(word):
                    yield Completion(command + " ", start_position=-len(word), display=command)
            return
        command, position = words[0], len(words) - 1
        if command == "/send" and position >= 2:
            yield from self._paths.get_completions(Document(" ".join(words[2:])), complete_event)
            return
        if command == "/send" and not word:
            return  # a file or a name: offer neither until something is typed
        if command in self.MEMBERS and position >= 2:
            names = contacts
        elif command == "/groupadd" and position == 1:
            names = groups
        elif command in ("/verify", "/remove") and position == 1:
            names = contacts
        elif command in ("/to", "/msg", "/send") and position == 1:
            names = contacts + groups
        elif command == "/accept" and position == 1:
            names = list(getattr(chats, "requests", None) or {})  # who asks to join your relay
        else:
            return
        for name in names:
            if name.startswith(word):
                yield Completion(name + " ", start_position=-len(word), display=name)
        if command == "/send" and position == 1:
            yield from self._paths.get_completions(Document(word), complete_event)


class ChatApp(Screen):
    """Chats on the left, the open chat on the right, what you type at the bottom."""

    def __init__(self, *, title: str = "Chatty", input=None, output=None,
                 refresh_seconds: float = REFRESH_SECONDS):
        self.title = title  # shown at the top: who you are, and where you chat
        self.connection = "connecting"
        self._chats: ChatList | None = None
        self._list: list[Conversation] = []
        self._lines: dict[str | None, list[Line]] = {None: []}  # None: Home
        self._unread: Counter[str] = Counter()
        self._scrolled = 0  # lines above the newest, while you read back
        self._warning = ""  # the latest security warning, in the status bar until you open another chat
        self._prompt = "> "
        self._question = False  # the prompt asks a question (yes or no), rather than who you talk to
        self._menu: Menu | None = None  # open over the chat, while you pick
        self._last_notice = ""  # the question a yes-or-no prompt asks
        self._typed: asyncio.Queue[str | None] = asyncio.Queue()
        self._leaving = False
        self._refresh_seconds = refresh_seconds
        self._running: asyncio.Task | None = None
        self._refreshing: asyncio.Task | None = None

        self.buffer = Buffer(
            multiline=False, history=InMemoryHistory(),  # the up arrow; memory only
            completer=ChatCompleter(lambda: self._chats), complete_while_typing=False,
            accept_handler=self._accept,
        )
        self.buffer.on_text_changed += lambda _: self.close_menu()  # typing instead of picking
        self.app: Application = Application(
            layout=Layout(self._layout(), focused_element=self.buffer),
            key_bindings=self._keys(), style=Style.from_dict(APP_STYLES),
            full_screen=True, mouse_support=False, input=input, output=output,
        )

    # --- the chat side -------------------------------------------------------------

    def attach(self, chats: ChatList) -> None:
        self._chats = chats
        self.refresh()

    def show(self, line: str) -> None:
        if not isinstance(line, Line):
            line = Line(("", line))
        if line.chat is None and line.startswith("* "):
            self._last_notice = line[2:]
        here = self._open_key()
        chat = line.chat
        if chat is None or chat == here:  # notices go where you are looking...
            self._add(here, line)
            if here is not None and chat is None:
                self._add(None, line)  # ...and to Home, which keeps them all
        else:
            self._add(chat, line)
            if line.incoming:
                self._unread[chat] += 1
        if line.parts and line.parts[0][0] == "warning" and chat is None:
            self._warning = str(line)
        self.app.invalidate()

    def _add(self, chat: str | None, line: Line) -> None:
        lines = self._lines.setdefault(chat, [])
        lines.append(line)
        del lines[:-KEEP_LINES]
        if chat == self._open_key() and self._scrolled:
            self._scrolled += 1  # stay where you were reading

    async def read_line(self, prompt: str) -> str | None:
        if self._leaving:
            return None
        self._start()
        self.refresh()
        self._prompt = prompt
        # The usual prompt follows the chat you open; a question stays as asked.
        self._question = self._chats is None or prompt != self._chats.prompt()
        if prompt == YES_OR_NO:  # "No" first: Enter alone never agrees to anything
            self._open(Menu(self._last_notice or "Your answer", [
                ("No", lambda: self._typed.put_nowait("no")),
                ("Yes", lambda: self._typed.put_nowait("yes")),
            ]))
        self.app.invalidate()
        line = await self._typed.get()
        if line is None:
            self._leaving = True
        return line

    async def connection_lost(self) -> None:
        if self._running is None or self._leaving:
            return
        self.connection = "disconnected"
        self._menu = None
        self._warning = "Disconnected from the relay: press Enter to leave"
        self._prompt, self._question = "press Enter to leave> ", True
        self.app.invalidate()
        await self._typed.get()

    async def close(self) -> None:
        self._leaving = True
        if self._refreshing:
            self._refreshing.cancel()
        if self._running is None:
            return
        if not self._running.done():
            with contextlib.suppress(Exception):
                self.app.exit()
        with contextlib.suppress(Exception, asyncio.CancelledError):
            await self._running

    def _start(self) -> None:
        if self._running is None:
            self._running = asyncio.ensure_future(self.app.run_async())
            self._running.add_done_callback(lambda _: self._typed.put_nowait(None))
            self._refreshing = asyncio.ensure_future(self._keep_refreshing())

    async def _keep_refreshing(self) -> None:
        while True:
            await asyncio.sleep(self._refresh_seconds)
            self.refresh()
            self.app.invalidate()

    def refresh(self) -> None:
        """Read the list of chats again (contacts may come and go in another terminal)."""
        if self._chats is not None:
            self._list = self._chats.conversations()

    # --- moving around -------------------------------------------------------------

    def _open_key(self) -> str | None:
        return key_of(self._chats.current) if self._chats else None

    def _entries(self) -> list[Conversation | None]:
        return [None, *self._list]

    def move(self, step: int) -> None:
        """Open the next (1) or previous (-1) chat in the list."""
        if self._chats is None:
            return
        entries = self._entries()
        keys = [key_of(entry) for entry in entries]
        here = self._open_key()
        index = keys.index(here) if here in keys else 0
        self.select(entries[(index + step) % len(entries)])

    def select(self, conversation: Conversation | None) -> None:
        if self._chats is None:
            return
        self._chats.open(conversation)
        key = key_of(conversation)
        if key is not None:
            self._unread.pop(key, None)
        if self.connection == "connected":
            self._warning = ""  # seen: it stays in its chat, and in Home
        self._scrolled = 0
        self.app.invalidate()

    def scroll(self, lines: int) -> None:
        shown = len(self._lines.get(self._open_key(), []))
        self._scrolled = max(0, min(self._scrolled + lines, max(shown - 1, 0)))
        self.app.invalidate()

    def _accept(self, buffer: Buffer) -> bool:
        self._typed.put_nowait(buffer.text)
        self._scrolled = 0
        return False  # clear the line (it stays in the up-arrow history)

    def _quit(self) -> None:
        self._typed.put_nowait(None)

    # --- the menu ------------------------------------------------------------------

    def open_menu(self) -> None:
        """Everything Chatty does, to pick from: no commands to remember."""
        if self._chats is None:
            return
        self.refresh()
        directs = [c for c in self._list if c.group is None]
        groups = [c for c in self._list if c.group is not None]
        current = self._chats.current
        choices: list[tuple[str, Callable[[], None]]] = [
            (f"Let {name} in (asks to join your relay)", self._run(f"/accept {name}"))
            for name in getattr(self._chats, "requests", None) or {}
        ]
        if self._list:
            choices.append(("Talk to...", lambda: self._open(Menu("Talk to", [
                (self._label(c), lambda c=c: self.select(c)) for c in self._list]))))
        if current is not None:
            choices.append((f"Send a file to {self._label(current)}", self._fill(
                "/send ", "type or drop the file here (Tab completes its name), then press Enter")))
        choices += [
            ("Add a friend (paste their invite code)", self._fill(
                "/add ", "paste your friend's invite code (chatty1....) here, then press Enter")),
            ("Show my invite code and safety number", self._run("/invite")),
        ]
        if directs:
            choices.append(("Compare safety numbers with...", self._pick_contact(
                "Compare safety numbers with", directs, "/verify")))
            choices.append(("Make a group", self._fill(
                "/newgroup ", "type the group's name, then the contacts in it, separated by spaces "
                              "(Tab completes names), then press Enter")))
        if groups and directs:
            choices.append(("Add someone to a group...", lambda: self._open(Menu("Add to which group?", [
                (self._label(g), lambda g=g: self._pick_contact(
                    f"Add who to {self._label(g)}?",
                    [c for c in directs if c.name not in g.recipients()], f"/groupadd {g.name}")())
                for g in groups]))))
        if directs:
            choices.append(("Remove a contact...", self._pick_contact("Remove which contact?", directs, "/remove")))
        choices += [
            ("All commands (help)", self._run("/help")),
            ("Quit Chatty", self._quit),
        ]
        self._open(Menu("Chatty", choices))

    def _run(self, command: str) -> Callable[[], None]:
        """A choice that runs a chat command, as if typed (and so checked as typed ones are)."""
        return lambda: self._typed.put_nowait(command)

    def _fill(self, start: str, hint: str) -> Callable[[], None]:
        """A choice that needs one thing typed or pasted: the command is started for you."""
        def fill() -> None:
            self.buffer.text = start
            self.buffer.cursor_position = len(start)
            self.show(notice(hint))
        return fill

    def _pick_contact(self, title: str, contacts: list[Conversation], command: str) -> Callable[[], None]:
        def pick() -> None:
            if not contacts:
                self.show(notice("nobody to choose: they are all in it already"))
                return
            self._open(Menu(title, [(c.name, self._run(f"{command} {c.name}")) for c in contacts]))
        return pick

    def _open(self, menu: Menu) -> None:
        self._menu = menu
        self.app.invalidate()

    def close_menu(self) -> None:
        if self._menu is not None:
            self._menu = None
            self.app.invalidate()

    def move_in_menu(self, step: int) -> None:
        if self._menu is not None:
            self._menu.chosen = (self._menu.chosen + step) % len(self._menu.choices)
            self.app.invalidate()

    def choose(self) -> None:
        """Do what the chosen line says (it may open another list)."""
        menu, self._menu = self._menu, None
        if menu is not None:
            menu.choices[menu.chosen][1]()
        self.app.invalidate()

    def _menu_text(self) -> StyleAndTextTuples:
        if self._menu is None:
            return []
        text: StyleAndTextTuples = [("class:menu.title", f" {self._menu.title} \n\n")]
        for number, (label, _) in enumerate(self._menu.choices):
            style = "class:menu.chosen" if number == self._menu.chosen else "class:menu"
            text += [(style, f" {'▸' if number == self._menu.chosen else ' '} {label} "), ("", "\n")]
        return text[:-1]

    # --- drawing -------------------------------------------------------------------

    def _layout(self):
        header = Window(FormattedTextControl(self._header), height=1, style="class:header")
        chats = Window(FormattedTextControl(self._chat_list), width=self._chat_list_width,
                       style="class:chats")
        self.messages = Window(
            FormattedTextControl(self._messages, get_cursor_position=self._bottom, show_cursor=False),
            wrap_lines=True,
        )
        prompt = Window(FormattedTextControl(lambda: [("class:prompt", self._prompt_text())]),
                        dont_extend_width=True)
        typing = Window(BufferControl(self.buffer, lexer=SimpleLexer("class:own")),
                        height=Dimension(min=1, max=3), dont_extend_height=True, wrap_lines=True)
        status = Window(FormattedTextControl(self._status), height=1, style="class:status")
        body = HSplit([
            header,
            VSplit([chats, Window(width=1, char="│", style="class:rule"), self.messages]),
            Window(height=1, char="─", style="class:rule"),
            VSplit([prompt, typing]),
            status,
        ])
        menu = ConditionalContainer(
            Frame(Window(FormattedTextControl(self._menu_text), width=Dimension(max=72), wrap_lines=True,
                         dont_extend_height=True), style="class:menu"),
            filter=Condition(lambda: self._menu is not None),
        )
        return FloatContainer(body, floats=[
            Float(content=menu),
            Float(xcursor=True, ycursor=True, content=CompletionsMenu(max_height=8)),
        ])

    def _prompt_text(self) -> str:
        if self._question or self._chats is None:
            return self._prompt
        return self._chats.prompt()

    def _header(self) -> StyleAndTextTuples:
        state = "header.ok" if self.connection == "connected" else "header.bad"
        return [("class:header", f" {self.title} · "), (f"class:{state}", self.connection), ("class:header", " ")]

    def _chat_list_width(self) -> Dimension:
        widest = max([len(HOME), *(len(self._label(c)) for c in self._list)])
        return Dimension.exact(min(max(widest + 9, 14), 30))

    @staticmethod
    def _label(conversation: Conversation | None) -> str:
        if conversation is None:
            return HOME
        return f"#{conversation.name}" if conversation.group else conversation.name

    def _chat_list(self) -> StyleAndTextTuples:
        text: StyleAndTextTuples = [("class:chats.title", " Chats\n")]
        here = self._open_key()
        for entry in self._entries():
            key = key_of(entry)
            unread = self._unread.get(key, 0) if key else 0
            label = self._label(entry)
            if key == here:
                text.append(("class:chats.open", f" ▸ {label} "))
            else:
                text.append(("", f"   {label} "))
            if unread:
                text.append(("class:chats.unread", f" {unread}"))
            text.append(("", "\n"))
        if not self._list:
            text.append(("class:notice", "   (none yet)\n"))
        return text

    def _visible(self) -> list[Line]:
        lines = self._lines.get(self._open_key(), [])
        return lines[:len(lines) - self._scrolled] if self._scrolled else lines

    def _messages(self) -> StyleAndTextTuples:
        text: StyleAndTextTuples = []
        for line in self._visible():
            text.extend((f"class:{style}" if style else "", part) for style, part in line.parts)
            text.append(("", "\n"))
        return text  # ends with an empty line, where the cursor keeps the newest in view

    def _bottom(self) -> Point:
        return Point(x=0, y=len(self._visible()))

    def _status(self) -> StyleAndTextTuples:
        if self._menu is not None:
            return [("class:status", f" {MENU_KEYS} ")]
        if self._scrolled:
            return [("class:status.alert", f" reading back ({self._scrolled} newer below): PgDn to return ")]
        if self._warning:
            return [("class:status.alert", f" {self._warning[:200]} ")]
        if self._unread:
            waiting = ", ".join(f"{chat} ({count})" for chat, count in self._unread.items())
            return [("class:status.alert", f" new: {waiting} "), ("class:status", " · Ctrl-N/Ctrl-P to open ")]
        return [("class:status", f" {KEYS} ")]

    def _keys(self) -> KeyBindings:
        keys = KeyBindings()
        in_menu = Condition(lambda: self._menu is not None)
        typed_nothing = Condition(lambda: not self.buffer.text)
        can_open = Condition(lambda: self._chats is not None and not self._question)

        @keys.add("enter", filter=in_menu & typed_nothing, eager=True)
        def _(event: KeyPressEvent) -> None:
            self.choose()

        @keys.add("enter", filter=~in_menu & typed_nothing & can_open, eager=True)
        def _(event: KeyPressEvent) -> None:
            self.open_menu()

        @keys.add("up", filter=in_menu, eager=True)
        def _(event: KeyPressEvent) -> None:
            self.move_in_menu(-1)

        @keys.add("down", filter=in_menu, eager=True)
        def _(event: KeyPressEvent) -> None:
            self.move_in_menu(1)

        @keys.add("escape", filter=in_menu, eager=True)
        def _(event: KeyPressEvent) -> None:
            self.close_menu()

        @keys.add("c-n")
        @keys.add("escape", "down")
        def _(event: KeyPressEvent) -> None:
            self.move(1)

        @keys.add("c-p")
        @keys.add("escape", "up")
        def _(event: KeyPressEvent) -> None:
            self.move(-1)

        @keys.add("pageup")
        def _(event: KeyPressEvent) -> None:
            self.scroll(self._page())

        @keys.add("pagedown")
        def _(event: KeyPressEvent) -> None:
            self.scroll(-self._page())

        @keys.add("f1")
        def _(event: KeyPressEvent) -> None:
            self._typed.put_nowait("/help")

        @keys.add("c-q")
        def _(event: KeyPressEvent) -> None:
            self._quit()

        @keys.add("c-c")
        @keys.add("c-d")
        def _(event: KeyPressEvent) -> None:
            if self.buffer.text:  # first a half-typed line goes, then the chat
                self.buffer.reset()
            else:
                self._quit()

        return keys

    def _page(self) -> int:
        info = self.messages.render_info
        return max((info.window_height if info else 10) - 2, 1)
