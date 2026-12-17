"""What the chat looks like: lines with styles, and the screens that show them.

Chatty's own formatting (times, names, notices) says how each part of a line
looks; what a friend sent is only ever plain text inside it, and has already
been checked to be printable (see ``protocol.Text``). So a message can
neither colour itself nor move the cursor.

``PlainScreen`` prints plain lines and reads plain lines: for pipes, scripts
and tests. ``RichScreen`` is the simple screen for a person at a terminal
(``chatty chat --simple``): prompt_toolkit keeps the line being typed at the
bottom, draws incoming lines above it (so they never break into what you
type), and shows them in colour. The full-screen app, with a list of chats,
is in ``app.py``.
"""

from __future__ import annotations

import asyncio
from abc import ABC, abstractmethod
from typing import Callable

from prompt_toolkit import PromptSession, print_formatted_text
from prompt_toolkit.formatted_text import FormattedText
from prompt_toolkit.lexers import SimpleLexer
from prompt_toolkit.styles import Style

# Style names, as Chatty's formatting uses them, and how the rich screen shows them.
STYLES = {
    "time": "ansibrightblack",
    "sender": "bold ansicyan",
    "group": "ansimagenta",
    "notice": "ansiyellow",
    "warning": "bold ansired",
    "prompt": "bold",
    "own": "ansigreen",  # what you type, and so your sent lines
}


YES_OR_NO = "yes or no> "  # the prompt of a yes-or-no question (the app offers the two answers)


def chat_key(name: str, *, group: bool) -> str:
    """Which chat a line belongs to: a contact's name, or ``#`` and a group's
    (usernames have no ``#``, so a group never takes a contact's place)."""
    return f"#{name}" if group else name


class Line(str):
    """A line of output: its text, which is what plain screens print, plus the
    style of each part, as ``(style name, text)`` pairs ("" is unstyled).

    ``chat`` is the chat it belongs to (see ``chat_key``; None: wherever you
    are looking), and ``incoming`` says that someone else wrote it, so the
    app counts it as unread until you open that chat.
    """

    parts: tuple[tuple[str, str], ...]
    chat: str | None
    incoming: bool

    def __new__(cls, *parts: tuple[str, str], chat: str | None = None, incoming: bool = False) -> Line:
        line = super().__new__(cls, "".join(text for _, text in parts))
        line.parts = parts
        line.chat = chat
        line.incoming = incoming
        return line


def notice(text: str) -> Line:
    """Status information, or a security warning (Chatty's own texts start those with WARNING)."""
    return Line(("warning" if text.startswith("WARNING") else "notice", f"* {text}"))


class Screen(ABC):
    """Where the chat is shown and typed."""

    @abstractmethod
    def show(self, line: str) -> None:
        """Show one line (a ``Line`` in colour, where the screen can)."""

    @abstractmethod
    async def read_line(self, prompt: str) -> str | None:
        """The next line typed, or None when the user is done (end of input)."""

    async def connection_lost(self) -> None:
        """The relay hung up: the notice saying so has been shown. A screen
        that would hide it when it closes waits here until you have read it."""

    async def close(self) -> None:
        """The chat is over: give the terminal back."""


class PlainScreen(Screen):
    """Plain lines in and out, exactly as typed and printed: no prompt, no colours."""

    def __init__(self, open_input: Callable[[], asyncio.Queue]):
        self._open_input = open_input  # starts reading; the queue ends with None
        self._lines: asyncio.Queue | None = None

    def show(self, line: str) -> None:
        print(line)

    async def read_line(self, prompt: str) -> str | None:
        if self._lines is None:
            self._lines = self._open_input()
        line = await self._lines.get()
        if line is None:  # the end stays the end: every later read is told so too
            self._lines.put_nowait(None)
        return line


class RichScreen(Screen):
    """A prompt at the bottom that shows who you talk to; incoming lines above it."""

    def __init__(self, *, input=None, output=None):
        self._style = Style.from_dict(STYLES)
        # In-memory history only (the up arrow): Chatty keeps no message history on disk.
        self._session = PromptSession(
            input=input, output=output, style=self._style, lexer=SimpleLexer("class:own"),
        )

    def show(self, line: str) -> None:
        parts = getattr(line, "parts", (("", line),))
        # Drawn above the prompt, which is then drawn again with what was typed so far.
        # prompt_toolkit writes text as text: an escape character would show as "?".
        print_formatted_text(
            FormattedText([(f"class:{style}" if style else "", text) for style, text in parts]),
            style=self._style, output=self._session.output,
        )

    async def read_line(self, prompt: str) -> str | None:
        try:
            return await self._session.prompt_async([("class:prompt", prompt)])
        except (EOFError, KeyboardInterrupt):  # Ctrl-D, Ctrl-C
            return None
