"""Finding a home relay's address, and opening its port on the router (UPnP)."""

import contextlib
import http.server
import socket
import threading

import pytest

from chatty import hosting
from chatty.hosting import Gateway, UpnpError, find_address, web_address

SERVICE = "urn:schemas-upnp-org:service:WANIPConnection:1"


def description(control="/ctl", service=SERVICE):
    return f"""<?xml version="1.0"?>
<root xmlns="urn:schemas-upnp-org:device-1-0"><device>
  <deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:1</deviceType>
  <deviceList><device><deviceList><device><serviceList>
    <service><serviceType>{service}</serviceType><controlURL>{control}</controlURL></service>
  </serviceList></device></deviceList></device></deviceList>
</device></root>""".encode()


def fault(code, text):
    return f"""<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body>
<s:Fault><detail><UPnPError xmlns="urn:schemas-upnp-org:control-1-0">
<errorCode>{code}</errorCode><errorDescription>{text}</errorDescription></UPnPError></detail></s:Fault>
</s:Body></s:Envelope>""".encode()


class Router:
    """A home router on localhost: answers UPnP searches, and forwards ports when asked."""

    def __init__(self, external="84.15.1.2"):
        self.external = external
        self.description = description()
        self.refuse = set()  # lease durations refused (None: every AddPortMapping)
        self.mappings = []
        self.location_host = "127.0.0.1"
        router = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                self._answer(200, router.description)

            def do_POST(self):
                body = self.rfile.read(int(self.headers["Content-Length"])).decode()
                action = self.headers["SOAPAction"].strip('"').split("#")[1]
                if action == "GetExternalIPAddress":
                    self._answer(200, self._response(action, f"<NewExternalIPAddress>{router.external}"
                                                             f"</NewExternalIPAddress>"))
                elif action == "AddPortMapping":
                    lease = int(body.split("<NewLeaseDuration>")[1].split("<")[0])
                    if None in router.refuse or lease in router.refuse:
                        self._answer(500, fault(718 if None in router.refuse else 725,
                                                "ConflictInMappingEntry" if None in router.refuse
                                                else "OnlyPermanentLeasesSupported"))
                        return
                    router.mappings.append({field: body.split(f"<{field}>")[1].split("<")[0] for field in (
                        "NewExternalPort", "NewProtocol", "NewInternalPort", "NewInternalClient",
                        "NewLeaseDuration", "NewPortMappingDescription")})
                    self._answer(200, self._response(action, ""))

            @staticmethod
            def _response(action, inner):
                return (f'<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/">'
                        f'<s:Body><u:{action}Response xmlns:u="{SERVICE}">{inner}</u:{action}Response>'
                        f'</s:Body></s:Envelope>').encode()

            def _answer(self, status, body):
                self.send_response(status)
                self.send_header("Content-Type", "text/xml")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        self.http = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.ssdp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.ssdp.bind(("127.0.0.1", 0))
        self.searches = []

    @property
    def address(self):
        return self.ssdp.getsockname()

    def _answer_searches(self):
        with contextlib.suppress(OSError):
            while True:
                data, sender = self.ssdp.recvfrom(4096)
                self.searches.append(data)
                location = f"http://{self.location_host}:{self.http.server_port}/desc.xml"
                self.ssdp.sendto(f"HTTP/1.1 200 OK\r\nST: x\r\nLOCATION: {location}\r\n\r\n".encode(), sender)

    def __enter__(self):
        threading.Thread(target=self.http.serve_forever, daemon=True).start()
        threading.Thread(target=self._answer_searches, daemon=True).start()
        return self

    def __exit__(self, *exc):
        self.http.shutdown()
        self.http.server_close()
        self.ssdp.close()


@pytest.fixture
def router():
    with Router() as r:
        yield r


def test_a_router_is_found_and_tells_its_public_address(router):
    gateway = Gateway.discover(timeout=0.5, ssdp=router.address)
    assert gateway is not None and gateway.service == SERVICE
    assert b"M-SEARCH" in router.searches[0] and b"InternetGatewayDevice" in router.searches[0]
    assert gateway.external_address() == "84.15.1.2"


def test_the_router_forwards_the_relay_s_port_for_good(router):
    gateway = Gateway.discover(timeout=0.5, ssdp=router.address)
    assert gateway.forward(7878, "192.168.1.20") == 0
    assert router.mappings == [{
        "NewExternalPort": "7878", "NewProtocol": "TCP", "NewInternalPort": "7878",
        "NewInternalClient": "192.168.1.20", "NewLeaseDuration": "0", "NewPortMappingDescription": "Chatty relay",
    }]


def test_a_router_that_only_forwards_for_a_while_gets_a_lease(router):
    router.refuse = {0}
    assert Gateway.discover(timeout=0.5, ssdp=router.address).forward(7878, "192.168.1.20") == hosting.LEASE


def test_a_router_s_refusal_says_why(router):
    router.refuse = {None}
    with pytest.raises(UpnpError, match="UPnP error 718: ConflictInMappingEntry"):
        Gateway.discover(timeout=0.5, ssdp=router.address).forward(7878, "192.168.1.20")


def test_nothing_answering_means_no_router():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as silent:
        silent.bind(("127.0.0.1", 0))
        assert Gateway.discover(timeout=0.2, ssdp=silent.getsockname()) is None


def test_an_answer_pointing_at_another_computer_is_ignored(router):
    router.location_host = "10.9.9.9"  # whatever answers must not send us elsewhere
    assert Gateway.discover(timeout=0.5, ssdp=router.address) is None


def test_a_router_may_only_point_at_itself_for_its_control(router):
    router.description = description(control="http://10.9.9.9/ctl")
    assert Gateway.discover(timeout=0.5, ssdp=router.address) is None


def test_a_router_without_port_forwarding_is_no_gateway(router):
    router.description = description(service="urn:schemas-upnp-org:service:Layer3Forwarding:1")
    assert Gateway.discover(timeout=0.5, ssdp=router.address) is None


def test_a_broken_description_is_no_gateway(router):
    router.description = b"<root><unclosed>"
    assert Gateway.discover(timeout=0.5, ssdp=router.address) is None


# --- a "what is my IP" service ------------------------------------------------------------

@pytest.fixture
def no_proxy(monkeypatch):
    for name in ("http_proxy", "HTTP_PROXY", "https_proxy", "HTTPS_PROXY", "all_proxy", "ALL_PROXY"):
        monkeypatch.delenv(name, raising=False)


@pytest.fixture
def website(no_proxy):
    pages = {}

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            body = pages.get(self.path, b"")
            self.send_response(200 if self.path in pages else 404)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield pages, f"http://127.0.0.1:{server.server_port}"
    server.shutdown()
    server.server_close()


def test_a_web_service_tells_the_public_address(website):
    pages, url = website
    pages["/good"] = b"84.15.1.2\n"
    assert web_address((f"{url}/good",)) == "84.15.1.2"


@pytest.mark.parametrize("answer", [b"10.0.0.7", b"127.0.0.1", b"<html>hello</html>", b"\xff\xfe", b""])
def test_an_address_that_is_not_public_is_not_taken(website, answer):
    pages, url = website
    pages["/bad"], pages["/good"] = answer, b"84.15.1.2"
    assert web_address((f"{url}/bad",)) is None
    assert web_address((f"{url}/bad", f"{url}/missing", f"{url}/good")) == "84.15.1.2"  # the next one


# --- all together -----------------------------------------------------------------------

class FakeGateway:
    def __init__(self, external="84.15.1.2", refuse=None):
        self.external, self.refuse, self.forwarded = external, refuse, []

    def external_address(self):
        return self.external

    def forward(self, port, to):
        if self.refuse:
            raise UpnpError(self.refuse)
        self.forwarded.append((port, to))
        return 0


def find(gateway=None, web=None, local="192.168.1.20"):
    def no_web():
        raise AssertionError("asked the web although the router answered")

    return find_address(7878, discover=lambda: gateway, web=(lambda: web) if web != "unused" else no_web,
                        local=lambda: local)


def test_the_router_answers_everything():
    gateway = FakeGateway()
    address = find(gateway, web="unused")
    assert (address.public, address.local, address.forwarded, address.notes) == ("84.15.1.2", "192.168.1.20", True, [])
    assert gateway.forwarded == [(7878, "192.168.1.20")] and address.gateway is gateway


def test_without_a_router_the_web_tells_the_address_and_the_port_is_forwarded_by_hand():
    address = find(None, web="84.15.1.2")
    assert address.public == "84.15.1.2" and not address.forwarded
    assert "did not answer" in address.notes[0]
    assert "Forward TCP port 7878 on your router to 192.168.1.20" in address.notes[-1]


def test_a_router_that_will_not_forward_says_why():
    address = find(FakeGateway(refuse="the router refused (UPnP error 718: ConflictInMappingEntry)"), web="unused")
    assert address.public == "84.15.1.2" and not address.forwarded
    assert any("ConflictInMappingEntry" in note for note in address.notes)
    assert "Forward TCP port 7878" in address.notes[-1]


def test_a_router_without_a_public_address_is_reported():
    # Carrier-grade NAT, or a second router: forwarding on this one is not enough.
    address = find(FakeGateway(external="100.64.3.4"), web="84.15.1.2")
    assert address.public == "84.15.1.2"
    assert any("100.64.3.4, is not a public one" in note for note in address.notes)


def test_with_nothing_found_the_local_address_is_used_for_your_own_network():
    address = find(None, web=None)
    assert address.public == "192.168.1.20" and not address.forwarded
    assert any("only people on your own network" in note for note in address.notes)
    assert find(None, web=None, local=None).public is None


def test_the_local_address_is_one_of_this_computer_s():
    local = hosting.local_address()
    assert local is None or not local.startswith("127.")
