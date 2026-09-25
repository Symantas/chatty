"""Wire protocol: strict message types and length-prefixed framing.

Every frame is ``[4-byte big-endian length][UTF-8 JSON object]``. The length is
checked against ``MAX_FRAME`` *before* the body is read, so a peer can never
make us allocate or wait for an oversized buffer.

Messages are frozen dataclasses. Each field declares a ``Field`` validator, and
the ``Message`` base class uses those validators polymorphically to encode,
decode and check every message the same way. Anything unexpected - unknown
type, missing or extra field, wrong type, out-of-range value - is rejected.
"""

from __future__ import annotations

import asyncio
import base64
import dataclasses
import json
import re
from abc import ABC, abstractmethod
from typing import Any, ClassVar

MAX_FRAME = 64 * 1024
MAX_CIPHERTEXT = 32 * 1024  # base64 grows data by 4/3, so this fits in a frame
MAX_COUNTER = 2**64 - 1  # message counters are 64-bit
_HEADER = 4
_AUTH_DOMAIN = b"chatty/auth/v2"


def auth_payload(nonce: bytes, username: str, server: str) -> bytes:
    """The bytes a client signs to prove it owns its identity key at login.

    Naming the relay stops a malicious relay from passing another relay's
    challenge to its users and replaying their signatures there. The nonce is
    fixed-size and the server name length-prefixed, so no two different
    (nonce, username, server) triples give the same bytes.
    """
    name = server.encode("ascii")
    return _AUTH_DOMAIN + nonce + len(name).to_bytes(1, "big") + name + username.encode("ascii")


class ProtocolError(Exception):
    """The peer sent something that violates the protocol."""


class ConnectionClosed(ProtocolError):
    """The connection ended (closed by the peer or timed out)."""


# --- field validators -------------------------------------------------------

class Field(ABC):
    """Describes one message field: how to validate it and map it to/from JSON."""

    required = True  # False: the field may be left out of the JSON object

    def omitted(self, value: Any) -> bool:
        """Whether ``value`` is sent by leaving the field out."""
        return False

    @abstractmethod
    def validate(self, name: str, value: Any) -> None:
        """Raise ProtocolError if ``value`` is not acceptable."""

    def to_json(self, value: Any) -> Any:
        return value

    def from_json(self, name: str, raw: Any) -> Any:
        self.validate(name, raw)
        return raw


class Text(Field):
    def __init__(self, max_len: int, pattern: str | None = None):
        self.max_len = max_len
        self.pattern = re.compile(pattern) if pattern else None

    def validate(self, name: str, value: Any) -> None:
        if not isinstance(value, str) or not 0 < len(value) <= self.max_len:
            raise ProtocolError(f"{name}: expected text of 1..{self.max_len} characters")
        if not value.isprintable():
            # Control / format characters could inject terminal escape sequences.
            raise ProtocolError(f"{name}: contains control characters")
        if self.pattern and not self.pattern.fullmatch(value):
            raise ProtocolError(f"{name}: invalid format")


class Int(Field):
    def __init__(self, low: int, high: int):
        self.low, self.high = low, high

    def validate(self, name: str, value: Any) -> None:
        # ``type(...) is int`` also rejects bool, which is a subclass of int.
        if type(value) is not int or not self.low <= value <= self.high:
            raise ProtocolError(f"{name}: expected integer in {self.low}..{self.high}")


class Bool(Field):
    def validate(self, name: str, value: Any) -> None:
        if not isinstance(value, bool):
            raise ProtocolError(f"{name}: expected true or false")


class Blob(Field):
    """Binary data, sent as canonical base64. Either an exact or a maximum size."""

    def __init__(self, *, size: int | None = None, max_size: int | None = None):
        if (size is None) == (max_size is None):
            raise ValueError("give exactly one of size / max_size")
        self.size, self.max_size = size, max_size

    def validate(self, name: str, value: Any) -> None:
        if not isinstance(value, bytes):
            raise ProtocolError(f"{name}: expected bytes")
        if self.size is not None and len(value) != self.size:
            raise ProtocolError(f"{name}: expected exactly {self.size} bytes")
        if self.max_size is not None and not 0 < len(value) <= self.max_size:
            raise ProtocolError(f"{name}: expected 1..{self.max_size} bytes")

    def to_json(self, value: bytes) -> str:
        return base64.b64encode(value).decode("ascii")

    def from_json(self, name: str, raw: Any) -> bytes:
        if not isinstance(raw, str):
            raise ProtocolError(f"{name}: expected base64 text")
        try:
            value = base64.b64decode(raw, validate=True)
        except ValueError as exc:
            raise ProtocolError(f"{name}: invalid base64") from exc
        if self.to_json(value) != raw:  # one canonical encoding per value
            raise ProtocolError(f"{name}: non-canonical base64")
        self.validate(name, value)
        return value


class Optional(Field):
    """Wraps another field so that ``None`` (JSON ``null``) is also accepted."""

    def __init__(self, inner: Field):
        self.inner = inner

    def validate(self, name: str, value: Any) -> None:
        if value is not None:
            self.inner.validate(name, value)

    def to_json(self, value: Any) -> Any:
        return None if value is None else self.inner.to_json(value)

    def from_json(self, name: str, raw: Any) -> Any:
        return None if raw is None else self.inner.from_json(name, raw)


class Omittable(Optional):
    """Like ``Optional``, but ``None`` is sent by leaving the field out (never
    as ``null``), so records without it encode exactly as before it existed."""

    required = False

    def omitted(self, value: Any) -> bool:
        return value is None

    def from_json(self, name: str, raw: Any) -> Any:
        if raw is None:
            raise ProtocolError(f"{name}: leave the field out instead")
        return self.inner.from_json(name, raw)


class Nested(Field):
    """Another ``Record``, as a JSON object within this one."""

    def __init__(self, record: type[Record]):
        self.record = record

    def validate(self, name: str, value: Any) -> None:
        if not isinstance(value, self.record):
            raise ProtocolError(f"{name}: expected {self.record.__name__}")

    def to_json(self, value: Record) -> dict[str, Any]:
        return value.to_json()

    def from_json(self, name: str, raw: Any) -> Record:
        if not isinstance(raw, dict):
            raise ProtocolError(f"{name}: expected an object")
        return self.record.from_json(raw)


USERNAME = Text(max_len=32, pattern=r"[a-z0-9_]+")
SERVER_NAME = Text(max_len=253, pattern=r"[a-z0-9.:-]+")  # lowercase hostname or IP address


def spec(field: Field, default: Any = dataclasses.MISSING) -> Any:
    """Attach a validator (and optionally a default) to a dataclass field."""
    return dataclasses.field(default=default, metadata={"spec": field})


# --- records and messages -------------------------------------------------

@dataclasses.dataclass(frozen=True)
class Record:
    """A frozen dataclass whose fields are checked by their ``Field`` specs.

    Encodes to a strict JSON object; decoding demands exactly the declared
    fields (an ``Omittable`` one may be left out).
    """

    def __post_init__(self) -> None:
        for f in dataclasses.fields(self):
            f.metadata["spec"].validate(f.name, getattr(self, f.name))

    def to_json(self) -> dict[str, Any]:
        specs = {f.name: f.metadata["spec"] for f in dataclasses.fields(self)}
        values = {name: getattr(self, name) for name in specs}
        return {name: specs[name].to_json(value) for name, value in values.items() if not specs[name].omitted(value)}

    @classmethod
    def from_json(cls, data: dict[str, Any]) -> Record:
        specs = {f.name: f.metadata["spec"] for f in dataclasses.fields(cls)}
        required = {name for name, field in specs.items() if field.required}
        if not required <= data.keys() <= specs.keys():
            raise ProtocolError("unexpected or missing fields")
        # A field left out takes its default.
        return cls(**{name: specs[name].from_json(name, raw) for name, raw in data.items()})

    def encode(self) -> bytes:
        return json.dumps(self.to_json(), separators=(",", ":")).encode("utf-8")

    @classmethod
    def decode(cls, raw: bytes) -> Record:
        return cls.from_json(_parse_object(raw))


_REGISTRY: dict[str, type[Message]] = {}


@dataclasses.dataclass(frozen=True)
class Message(Record):
    """A record sent on the wire, tagged with its ``TYPE``.

    Subclasses only declare ``TYPE`` and their fields; ``Message.decode``
    looks up the right subclass from the tag.
    """

    TYPE: ClassVar[str] = ""

    def __init_subclass__(cls, **kwargs: Any) -> None:
        super().__init_subclass__(**kwargs)
        if cls.TYPE:
            if cls.TYPE in _REGISTRY:
                raise TypeError(f"duplicate message type {cls.TYPE!r}")
            _REGISTRY[cls.TYPE] = cls

    def to_json(self) -> dict[str, Any]:
        return {"type": self.TYPE, **super().to_json()}

    @classmethod
    def decode(cls, raw: bytes) -> Message:
        data = _parse_object(raw)
        kind = data.pop("type", None)
        subclass = _REGISTRY.get(kind) if isinstance(kind, str) else None
        if subclass is None:
            raise ProtocolError("unknown message type")
        return subclass.from_json(data)


def _parse_object(raw: bytes) -> dict[str, Any]:
    try:
        text = raw.decode("utf-8")  # json.loads(bytes) would also guess UTF-16/32
        data = json.loads(text, object_pairs_hook=_no_duplicates, parse_constant=_no_constants)
    except (ValueError, RecursionError) as exc:
        raise ProtocolError("malformed JSON") from exc
    if not isinstance(data, dict):
        raise ProtocolError("expected a JSON object")
    return data


def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate key")
    return result


def _no_constants(name: str) -> Any:
    raise ValueError(f"{name} is not allowed")


# Client -> server login: Hello, (server) Challenge, Auth, (server) Welcome.

@dataclasses.dataclass(frozen=True)
class Hello(Message):
    TYPE: ClassVar[str] = "hello"
    username: str = spec(USERNAME)
    identity: bytes = spec(Blob(size=32))


@dataclasses.dataclass(frozen=True)
class Challenge(Message):
    TYPE: ClassVar[str] = "challenge"
    nonce: bytes = spec(Blob(size=32))
    server: str = spec(SERVER_NAME)


@dataclasses.dataclass(frozen=True)
class Auth(Message):
    TYPE: ClassVar[str] = "auth"
    signature: bytes = spec(Blob(size=64))


@dataclasses.dataclass(frozen=True)
class Welcome(Message):
    TYPE: ClassVar[str] = "welcome"


@dataclasses.dataclass(frozen=True)
class Ping(Message):
    """Keep-alive sent by an idle client so the server does not time it out."""

    TYPE: ClassVar[str] = "ping"


@dataclasses.dataclass(frozen=True)
class Error(Message):
    TYPE: ClassVar[str] = "error"
    reason: str = spec(Text(max_len=200))


@dataclasses.dataclass(frozen=True)
class Undeliverable(Message):
    """Server -> client: a message to ``peer`` could not be delivered (offline)."""

    TYPE: ClassVar[str] = "undeliverable"
    peer: str = spec(USERNAME)


@dataclasses.dataclass(frozen=True)
class Routed(Message):
    """A message between two users that the server forwards without reading.

    ``peer`` is the *recipient* when a client sends it and is rewritten to the
    authenticated *sender* by the server on delivery. The server treats every
    subclass the same way, so new peer-to-peer message types need no server change.
    """

    peer: str = spec(USERNAME)


@dataclasses.dataclass(frozen=True)
class Offer(Routed):
    """Signed ephemeral key, starting or answering a handshake."""

    TYPE: ClassVar[str] = "offer"
    ephemeral: bytes = spec(Blob(size=32))
    signature: bytes = spec(Blob(size=64))
    reply: bool = spec(Bool())


@dataclasses.dataclass(frozen=True)
class Cipher(Routed):
    """An end-to-end encrypted chat message."""

    TYPE: ClassVar[str] = "cipher"
    counter: int = spec(Int(0, MAX_COUNTER))
    ciphertext: bytes = spec(Blob(max_size=MAX_CIPHERTEXT))


# --- framing ----------------------------------------------------------------

class Connection:
    """Sends and receives whole, validated messages over an asyncio stream.

    After any ``ProtocolError`` the stream may be out of sync: close it.
    """

    def __init__(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        *,
        read_timeout: float | None = None,
    ):
        self._reader = reader
        self._writer = writer
        self.read_timeout = read_timeout

    async def send(self, message: Message) -> None:
        body = message.encode()
        if len(body) > MAX_FRAME:
            raise ProtocolError("message too large")
        self._writer.write(len(body).to_bytes(_HEADER, "big") + body)
        await self._writer.drain()

    async def receive(self) -> Message:
        try:
            return await asyncio.wait_for(self._receive(), self.read_timeout)
        except asyncio.TimeoutError as exc:
            raise ConnectionClosed("read timed out") from exc

    async def _receive(self) -> Message:
        try:
            header = await self._reader.readexactly(_HEADER)
            length = int.from_bytes(header, "big")
            if not 0 < length <= MAX_FRAME:
                raise ProtocolError("invalid frame length")
            body = await self._reader.readexactly(length)
        except (asyncio.IncompleteReadError, ConnectionError) as exc:
            raise ConnectionClosed("connection closed") from exc
        return Message.decode(body)

    async def close(self) -> None:
        self._writer.close()
        try:
            await self._writer.wait_closed()
        except OSError:  # ConnectionError, or TLS failing to shut down cleanly: closed all the same
            pass
