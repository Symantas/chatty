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
right, the chat you have open. Each chat keeps its own lines, in memory only:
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
from collections import Counter
from collections.abc import Callable, Iterable
from typing import TYPE_CHECKING

from prompt_toolkit.application import Application
from prompt_toolkit.buffer import Buffer
from prompt_toolkit.completion import CompleteEvent, Completer, Completion, PathCompleter
from prompt_toolkit.data_structures import Point
from prompt_toolkit.document import Document
from prompt_toolkit.formatted_text import StyleAndTextTuples
from prompt_toolkit.history import InMemoryHistory
from prompt_toolkit.key_binding import KeyBindings, KeyPressEvent
from prompt_toolkit.layout import (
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

from .screen import STYLES, Line, Screen, chat_key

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
}

KEYS = "Enter send · Tab complete · Ctrl-N/Ctrl-P next/previous chat · PgUp/PgDn scroll · F1 help · Ctrl-Q quit"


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
        self.app.invalidate()
        line = await self._typed.get()
        if line is None:
            self._leaving = True
        return line

    async def connection_lost(self) -> None:
        if self._running is None or self._leaving:
            return
        self.connection = "disconnected"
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
        return FloatContainer(body, floats=[Float(
            xcursor=True, ycursor=True,
            content=CompletionsMenu(max_height=8),
        )])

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
