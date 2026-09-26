"""Finding the address friends use to reach a relay on this computer.

A relay at home sits behind a router: friends on the internet dial the
router's *public* address, and the router must forward the relay's port to
this computer's *local* address. ``find_address`` works both out:

1. The local address: the one this computer uses to reach the internet
   (asked of the operating system; nothing is sent).
2. The router, asked with UPnP (the protocol home routers use to let
   programs open a port): its public address, and a port forwarding for the
   relay. Nothing leaves your network for this.
3. If the router does not answer (UPnP is off on many routers), or its
   address is not a public one (your provider shares one among many
   customers, or there is a second router in between), a public "what is my
   IP" service over HTTPS. It sees your address, as any website does, and
   nothing else. The port must then be forwarded by hand.

Whatever a router or service answers is checked (it must be a valid public
address) before it is used, and a router may only point us at itself.
"""

from __future__ import annotations

import dataclasses
import ipaddress
import socket
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Callable
from xml.etree import ElementTree
from xml.sax.saxutils import escape

SSDP_ADDRESS = ("239.255.255.250", 1900)
_SEARCH_TARGETS = (
    "urn:schemas-upnp-org:device:InternetGatewayDevice:1",
    "urn:schemas-upnp-org:device:InternetGatewayDevice:2",
)
_SERVICES = (
    "urn:schemas-upnp-org:service:WANIPConnection:",
    "urn:schemas-upnp-org:service:WANPPPConnection:",
)
WEB_SERVICES = ("https://api.ipify.org", "https://ipv4.icanhazip.com")  # IPv4: what routers forward
MAX_RESPONSE = 64 * 1024  # a router's or service's answer is small; never read more
DESCRIPTION = "Chatty relay"
LEASE = 7 * 24 * 3600  # for routers that refuse a forwarding without an end (seconds)


class UpnpError(Exception):
    """The router did not do what was asked; the message says why."""


@dataclasses.dataclass
class Address:
    """Where friends reach a relay on this computer, and what to tell its operator."""

    public: str | None  # the address friends dial
    local: str | None  # this computer's address in its own network
    forwarded: bool = False  # the router forwards the port here (UPnP did it)
    lease: int = 0  # seconds the forwarding lasts, if not for good: renew it before then
    gateway: Gateway | None = None  # the router that forwards it
    notes: list[str] = dataclasses.field(default_factory=list)


def local_address() -> str | None:
    """This computer's address on the network it reaches the internet through."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
            probe.connect(("192.0.2.1", 9))  # a documentation address: no packet is sent
            address = probe.getsockname()[0]
    except OSError:
        return None
    return None if ipaddress.ip_address(address).is_loopback else address


def is_public(address: str) -> bool:
    try:
        return ipaddress.ip_address(address).is_global
    except ValueError:
        return False


# --- UPnP ------------------------------------------------------------------------------

class Gateway:
    """A router's UPnP port forwarding service (WANIPConnection or WANPPPConnection)."""

    def __init__(self, control_url: str, service: str, timeout: float = 3.0):
        self.control_url, self.service, self._timeout = control_url, service, timeout

    @classmethod
    def discover(cls, timeout: float = 2.0, ssdp: tuple[str, int] = SSDP_ADDRESS) -> Gateway | None:
        """Ask the local network for a router that speaks UPnP; None if none answers in time."""
        for location in _search(timeout, ssdp):
            try:
                gateway = cls._from_description(location, timeout)
            except (OSError, UpnpError, ElementTree.ParseError, ValueError):
                continue
            if gateway is not None:
                return gateway
        return None

    @classmethod
    def _from_description(cls, location: str, timeout: float) -> Gateway | None:
        root = ElementTree.fromstring(_fetch(location, timeout=timeout))
        base = next((e.text for e in root.iter() if _local(e.tag) == "URLBase" and e.text), location)
        for service in (e for e in root.iter() if _local(e.tag) == "service"):
            fields = {_local(child.tag): (child.text or "").strip() for child in service}
            if fields.get("serviceType", "").startswith(_SERVICES) and fields.get("controlURL"):
                control = urllib.parse.urljoin(base, fields["controlURL"])
                if urllib.parse.urlsplit(control).hostname != urllib.parse.urlsplit(location).hostname:
                    continue  # a router may only point at itself
                return cls(control, fields["serviceType"], timeout)
        return None

    def external_address(self) -> str:
        return self._call("GetExternalIPAddress", {})["NewExternalIPAddress"]

    def forward(self, port: int, to: str) -> int:
        """Forward TCP ``port`` to ``to``; returns how long it lasts (0: for good)."""
        for lease in (0, LEASE):  # some routers only take one or the other
            try:
                self._call("AddPortMapping", {
                    "NewRemoteHost": "", "NewExternalPort": port, "NewProtocol": "TCP",
                    "NewInternalPort": port, "NewInternalClient": to, "NewEnabled": 1,
                    "NewPortMappingDescription": DESCRIPTION, "NewLeaseDuration": lease,
                })
                return lease
            except UpnpError as exc:
                error = exc
        raise error

    def _call(self, action: str, arguments: dict[str, object]) -> dict[str, str]:
        args = "".join(f"<{name}>{escape(str(value))}</{name}>" for name, value in arguments.items())
        body = (
            '<?xml version="1.0"?>'
            '<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" '
            's:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/"><s:Body>'
            f'<u:{action} xmlns:u="{escape(self.service)}">{args}</u:{action}>'
            "</s:Body></s:Envelope>"
        ).encode()
        headers = {"Content-Type": 'text/xml; charset="utf-8"', "SOAPAction": f'"{self.service}#{action}"'}
        try:
            answer = _fetch(self.control_url, body, headers, self._timeout)
        except urllib.error.HTTPError as exc:  # a SOAP fault comes with status 500
            raise UpnpError(_fault(exc.read(MAX_RESPONSE)) or f"the router answered {exc.code}") from exc
        except OSError as exc:
            raise UpnpError(f"the router did not answer: {exc}") from exc
        try:
            root = ElementTree.fromstring(answer)
        except ElementTree.ParseError as exc:
            raise UpnpError("the router's answer is not valid") from exc
        response = next((e for e in root.iter() if _local(e.tag) == f"{action}Response"), None)
        if response is None:
            raise UpnpError(_fault(answer) or "the router's answer is not valid")
        return {_local(child.tag): (child.text or "").strip() for child in response}


def _search(timeout: float, ssdp: tuple[str, int]) -> list[str]:
    """The description URLs of the routers that answer a UPnP search, in the order they answered."""
    locations: list[str] = []
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
            for target in _SEARCH_TARGETS:
                sock.sendto((f"M-SEARCH * HTTP/1.1\r\nHOST: {ssdp[0]}:{ssdp[1]}\r\n"
                             f'MAN: "ssdp:discover"\r\nMX: 1\r\nST: {target}\r\n\r\n').encode(), ssdp)
            deadline = time.monotonic() + timeout
            while (left := deadline - time.monotonic()) > 0:
                sock.settimeout(left)
                try:
                    data, (sender, _) = sock.recvfrom(4096)
                except socket.timeout:
                    break
                location = _header(data, "location")
                # Only a router's own address: whatever answers must not send us elsewhere.
                if location and location not in locations and _points_at(location, sender):
                    locations.append(location)
    except OSError:
        pass  # no network, or no multicast: no router found
    return locations


def _header(response: bytes, name: str) -> str | None:
    for line in response.decode("latin-1").split("\r\n")[1:]:
        key, _, value = line.partition(":")
        if key.strip().lower() == name:
            return value.strip()
    return None


def _points_at(url: str, host: str) -> bool:
    try:
        parts = urllib.parse.urlsplit(url)
        return parts.scheme == "http" and parts.hostname == host
    except ValueError:
        return False


def _fault(answer: bytes) -> str | None:
    try:
        root = ElementTree.fromstring(answer)
    except ElementTree.ParseError:
        return None
    fields = {_local(e.tag): (e.text or "").strip() for e in root.iter()}
    if "errorCode" not in fields:
        return None
    return f"the router refused (UPnP error {fields['errorCode']}: {fields.get('errorDescription') or 'no reason given'})"


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


_LAN = urllib.request.build_opener(urllib.request.ProxyHandler({}))  # the router is never behind a proxy


def _fetch(url: str, data: bytes | None = None, headers: dict[str, str] | None = None,
           timeout: float = 3.0, opener: urllib.request.OpenerDirector = _LAN) -> bytes:
    request = urllib.request.Request(url, data=data, headers=headers or {})
    with opener.open(request, timeout=timeout) as response:
        return response.read(MAX_RESPONSE)


# --- the web ---------------------------------------------------------------------------

def web_address(services: tuple[str, ...] = WEB_SERVICES, timeout: float = 5.0) -> str | None:
    """Your public address as a "what is my IP" service sees it; None if none answers sensibly."""
    for url in services:
        try:
            text = _fetch(url, timeout=timeout, opener=urllib.request.build_opener()).decode("ascii").strip()
        except (OSError, UnicodeDecodeError, ValueError):
            continue
        if is_public(text):
            return str(ipaddress.ip_address(text))
    return None


# --- all together ----------------------------------------------------------------------

def find_address(port: int, *, discover: Callable[[], Gateway | None] = Gateway.discover,
                 web: Callable[[], str | None] = web_address,
                 local: Callable[[], str | None] = local_address) -> Address:
    """Where friends on the internet reach a relay on this computer's ``port``,
    with the port forwarded by the router if it lets us."""
    address = Address(public=None, local=local())
    gateway = discover()
    if gateway is None:
        address.notes.append("Your router did not answer (UPnP is off, or not supported).")
    else:
        try:
            router = gateway.external_address()
        except UpnpError as exc:
            router = None
            address.notes.append(f"Could not ask your router for its address: {exc}.")
        if router and is_public(router):
            address.public = str(ipaddress.ip_address(router))
        elif router:
            address.notes.append(
                f"Your router's own internet address, {router}, is not a public one: your internet "
                f"provider may share one address among many customers, or there is a second router "
                f"in between. Friends on the internet may not reach you then; ask your provider for "
                f"a public address, or have a friend with one run the relay."
            )
        if address.local:
            try:
                address.lease = gateway.forward(port, address.local)
                address.forwarded, address.gateway = True, gateway
            except UpnpError as exc:
                address.notes.append(f"Could not open port {port} on your router: {exc}.")
    if address.public is None:
        address.public = web()
    if address.public is None:
        address.notes.append("Could not find your public address.")
        if address.local:
            address.public = address.local
            address.notes.append(f"Using your local address, {address.local}: only people on your "
                                 f"own network can connect.")
    elif not address.forwarded:
        where = f" to {address.local}" if address.local else " to this computer"
        address.notes.append(
            f"Forward TCP port {port} on your router{where}: open your router's settings "
            f"(often http://192.168.1.1 or http://192.168.0.1) and look for 'port forwarding'."
        )
    return address
