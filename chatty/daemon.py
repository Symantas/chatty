"""``chatty-relay``: this computer as the always-on relay for you and your friends.

``chatty-relay install`` (once, with your passphrase) sets the relay up, then
has the operating system start ``chatty-relay run`` whenever the computer
starts, before anyone logs in:

* Windows: a Task Scheduler task at startup, run as you without a stored
  password (S4U), restarted when it fails, plus a firewall rule for its port;
* macOS: a LaunchDaemon (``/Library/LaunchDaemons``) run as you, kept alive;
* Linux: a systemd user service, kept alive, started at boot by "lingering".

Windows and macOS need administrator rights for that one step; they are asked
for then. ``run`` keeps the computer from going to sleep while it hosts (a
sleeping computer runs nothing: its network is off), restarts the relay when
it stops, checks every hour that the router still forwards the port and
whether your public address changed, and writes what happens to
``~/.chatty/service/relay.log``.

Nobody is there to type the passphrase at boot, so ``run`` never unlocks
your private key: it checks your signed contact list with your *public* key,
recorded by ``install`` (see ``KeyStore.open_public``). Your OS keyring, where
the rollback check lives, is locked until you log in; until then only the
signature is checked (``UntilReadableAnchor``).
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import getpass
import json
import logging
import logging.handlers
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Callable

from . import cli, hosting
from .crypto import CryptoError, PublicIdentity
from .invite import Invite
from . import keystore
from .keystore import KeyStore, KeyStoreError, UntilReadableAnchor

log = logging.getLogger("chatty.relay")

SERVICE_DIR = "service"  # in the Chatty home; relay/ holds only the certificate
CONFIG_FILE = "service.json"
LOG_FILE = "relay.log"
NAME = "chatty-relay"  # systemd unit
LABEL = "org.chatty.relay"  # launchd
TASK = "Chatty relay"  # Windows Task Scheduler, and its firewall rule
ADDRESS_CHECK = 3600.0  # seconds between checks of the public address and the port forwarding
FIRST_RETRY, MAX_RETRY = 5.0, 300.0  # seconds to wait before starting a stopped relay again


class ServiceError(Exception):
    """Something the user must fix; the message says what."""


Runner = Callable[..., subprocess.CompletedProcess]


def _run(command: list[str], **kwargs) -> subprocess.CompletedProcess:
    return subprocess.run(command, capture_output=True, text=True, **kwargs)


# --- the settings install records ------------------------------------------------------

def service_dir(home: Path) -> Path:
    return Path(home) / SERVICE_DIR


def save_config(home: Path, username: str, public_key: PublicIdentity) -> None:
    folder = service_dir(home)
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(folder, 0o700)
    path = folder / CONFIG_FILE
    tmp = path.with_name(path.name + ".tmp")
    tmp.unlink(missing_ok=True)
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump({"username": username, "public_key": public_key.hex()}, f, indent=2)
    os.replace(tmp, path)


def load_config(home: Path) -> tuple[str, PublicIdentity]:
    path = service_dir(home) / CONFIG_FILE
    try:
        data = json.loads(path.read_text())
        return data["username"], PublicIdentity.from_hex(data["public_key"])
    except FileNotFoundError:
        raise ServiceError(f"this computer is not set up as the relay yet: run 'chatty-relay install'") from None
    except (OSError, ValueError, KeyError, TypeError, CryptoError) as exc:
        raise ServiceError(f"{path} cannot be read ({exc}); run 'chatty-relay install' again") from exc


# --- starting at boot, per system ------------------------------------------------------

def run_command(home: Path) -> list[str]:
    """What the operating system starts: this Python, in the background where it can."""
    python = Path(sys.executable)
    if sys.platform == "win32" and (python.parent / "pythonw.exe").exists():
        python = python.parent / "pythonw.exe"  # no console window
    return [str(python), "-m", "chatty.daemon", "--home", str(home), "run"]


def _systemd_word(part: str) -> str:
    """One quoted word of an ExecStart line (% starts a systemd specifier: %% is a %)."""
    return '"' + part.replace("\\", "\\\\").replace('"', '\\"').replace("%", "%%") + '"'


def systemd_unit(home: Path) -> str:
    command = " ".join(_systemd_word(part) for part in run_command(home))
    return (
        "[Unit]\n"
        "Description=Chatty relay\n"
        "After=network-online.target\n\n"
        "[Service]\n"
        f"ExecStart={command}\n"
        "Restart=always\n"
        "RestartSec=10\n\n"
        "[Install]\n"
        "WantedBy=default.target\n"
    )


def launchd_plist(home: Path, user: str) -> str:
    def escape(text: str) -> str:
        return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")

    arguments = "".join(f"\n        <string>{escape(part)}</string>" for part in run_command(home))
    logs = escape(str(service_dir(home) / "launchd.log"))
    return f"""<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>{LABEL}</string>
    <key>UserName</key>
    <string>{escape(user)}</string>
    <key>ProgramArguments</key>
    <array>{arguments}
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>StandardOutPath</key>
    <string>{logs}</string>
    <key>StandardErrorPath</key>
    <string>{logs}</string>
</dict>
</plist>
"""


def _ps(text: str) -> str:
    """A PowerShell single-quoted string."""
    return "'" + text.replace("'", "''") + "'"


def windows_install_script(home: Path, user: str, port: int) -> str:
    program, *arguments = run_command(home)
    argument_line = " ".join(f'"{a}"' for a in arguments)
    return f"""$ErrorActionPreference = 'Stop'
$action = New-ScheduledTaskAction -Execute {_ps(program)} -Argument {_ps(argument_line)}
$trigger = New-ScheduledTaskTrigger -AtStartup
$principal = New-ScheduledTaskPrincipal -UserId {_ps(user)} -LogonType S4U -RunLevel Limited
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable `
    -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit ([TimeSpan]::Zero)
Register-ScheduledTask -TaskName {_ps(TASK)} -Action $action -Trigger $trigger -Principal $principal `
    -Settings $settings -Force | Out-Null
Get-NetFirewallRule -DisplayName {_ps(TASK)} -ErrorAction SilentlyContinue | Remove-NetFirewallRule
New-NetFirewallRule -DisplayName {_ps(TASK)} -Direction Inbound -Action Allow -Protocol TCP `
    -LocalPort {port} -Program {_ps(program)} | Out-Null
Start-ScheduledTask -TaskName {_ps(TASK)}
"""


def windows_uninstall_script() -> str:
    return f"""$ErrorActionPreference = 'Continue'
Stop-ScheduledTask -TaskName {_ps(TASK)} -ErrorAction SilentlyContinue
Unregister-ScheduledTask -TaskName {_ps(TASK)} -Confirm:$false -ErrorAction SilentlyContinue
Get-NetFirewallRule -DisplayName {_ps(TASK)} -ErrorAction SilentlyContinue | Remove-NetFirewallRule
"""


def _windows_elevated(script: str, run: Runner) -> None:
    """Run a PowerShell script with administrator rights (Windows asks you: UAC)."""
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder) / "chatty-relay.ps1"
        path.write_text(script, encoding="utf-8-sig")  # Windows PowerShell reads UTF-8 only with a BOM
        inner = f"-NoProfile -ExecutionPolicy Bypass -File \"{path}\""
        result = run(["powershell", "-NoProfile", "-Command",
                      f"$p = Start-Process powershell -Verb RunAs -Wait -PassThru -ArgumentList {_ps(inner)}; "
                      f"exit $p.ExitCode"])
    if result.returncode != 0:
        raise ServiceError("Windows did not set up the relay task (administrator rights refused, "
                           f"or: {(result.stderr or result.stdout).strip() or 'no reason given'})")


def _checked(run: Runner, command: list[str], what: str) -> None:
    try:
        result = run(command)
    except FileNotFoundError:
        raise ServiceError(f"{command[0]} was not found, which {what} needs") from None
    if result.returncode != 0:
        raise ServiceError(f"{what} failed: {(result.stderr or result.stdout).strip() or 'no reason given'}")


def register(home: Path, port: int, *, platform: str = sys.platform, run: Runner = _run,
             user: str | None = None) -> str:
    """Have the system start the relay at boot; returns what was done, for the user."""
    user = user or getpass.getuser()
    if platform == "win32":
        domain = os.environ.get("USERDOMAIN")
        _windows_elevated(windows_install_script(home, f"{domain}\\{user}" if domain else user, port), run)
        return (f"Windows starts the relay when the computer starts (Task Scheduler: '{TASK}'), "
                f"and its firewall lets friends in on port {port}.")
    if platform == "darwin":
        with tempfile.TemporaryDirectory() as folder:
            plist = Path(folder) / f"{LABEL}.plist"
            plist.write_text(launchd_plist(home, user))
            target = f"/Library/LaunchDaemons/{LABEL}.plist"
            print("macOS asks for your password (administrator rights) to start the relay at boot.")
            run(["sudo", "launchctl", "bootout", f"system/{LABEL}"])  # an older one, if any
            _checked(run, ["sudo", "install", "-m", "644", "-o", "root", "-g", "wheel", str(plist), target],
                     "saving the relay's launch settings")
            _checked(run, ["sudo", "launchctl", "bootstrap", "system", target], "starting the relay")
        return "macOS starts the relay when the computer starts (a LaunchDaemon, run as you)."
    unit = Path.home() / ".config" / "systemd" / "user" / f"{NAME}.service"
    unit.parent.mkdir(parents=True, exist_ok=True)
    unit.write_text(systemd_unit(home))
    _checked(run, ["systemctl", "--user", "daemon-reload"], "systemd")
    _checked(run, ["systemctl", "--user", "enable", "--now", f"{NAME}.service"], "starting the relay")
    _checked(run, ["loginctl", "enable-linger", user], "starting the relay at boot (loginctl enable-linger)")
    return f"systemd starts the relay when the computer starts (user service {NAME}, lingering)."


def unregister(*, platform: str = sys.platform, run: Runner = _run) -> None:
    if platform == "win32":
        _windows_elevated(windows_uninstall_script(), run)
    elif platform == "darwin":
        run(["sudo", "launchctl", "bootout", f"system/{LABEL}"])
        run(["sudo", "rm", "-f", f"/Library/LaunchDaemons/{LABEL}.plist"])
    else:
        run(["systemctl", "--user", "disable", "--now", f"{NAME}.service"])
        (Path.home() / ".config" / "systemd" / "user" / f"{NAME}.service").unlink(missing_ok=True)
        run(["systemctl", "--user", "daemon-reload"])


# --- keeping the computer awake --------------------------------------------------------

class KeepAwake:
    """Keeps the computer from going to sleep (the screen may still turn off) while in use.

    A laptop may sleep anyway when its lid is closed, or on battery, as its
    system decides: leave it plugged in and open.
    """

    _WINDOWS_AWAKE = 0x80000000 | 0x00000001  # ES_CONTINUOUS | ES_SYSTEM_REQUIRED
    _quiet = dict(stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def __init__(self, platform: str = sys.platform, popen: Callable[..., subprocess.Popen] = subprocess.Popen):
        self._platform, self._popen = platform, popen
        self._child: subprocess.Popen | None = None
        self.how: str | None = None  # None: sleep is not held off

    def __enter__(self) -> KeepAwake:
        try:
            if self._platform == "win32":
                import ctypes
                if ctypes.windll.kernel32.SetThreadExecutionState(self._WINDOWS_AWAKE):
                    self.how = "Windows (SetThreadExecutionState)"
            elif self._platform == "darwin":  # ends with us, however we end
                self._child = self._popen(["caffeinate", "-s", "-i", "-w", str(os.getpid())], **self._quiet)
                self.how = "caffeinate"
            elif shutil.which("systemd-inhibit"):
                # Holds sleep off while its command runs: one that ends with us, however we end.
                self._child = self._popen(["systemd-inhibit", "--what=sleep:idle", "--who=Chatty relay",
                                           "--why=friends chat through this computer", "--mode=block",
                                           "sh", "-c", f"while kill -0 {os.getpid()} 2>/dev/null; do sleep 30; done"],
                                          **self._quiet)
                self.how = "systemd-inhibit"
            if self._child is not None:
                with contextlib.suppress(subprocess.TimeoutExpired):
                    self._child.wait(1)  # one that ends at once was refused (by polkit, say)
                    self.how, self._child = None, None
        except (OSError, AttributeError) as exc:
            log.warning("cannot keep the computer awake: %s", exc)
        if self.how:
            log.info("keeping the computer awake while the relay runs (%s)", self.how)
        else:
            log.warning("cannot keep the computer awake here: if it goes to sleep, friends cannot chat")
        return self

    def __exit__(self, *exc: object) -> None:
        if self._platform == "win32" and self.how:
            import ctypes
            ctypes.windll.kernel32.SetThreadExecutionState(0x80000000)  # ES_CONTINUOUS: sleep allowed again
        if self._child is not None:
            self._child.terminate()
            with contextlib.suppress(subprocess.TimeoutExpired):
                self._child.wait(5)


# --- running ---------------------------------------------------------------------------

def open_store(home: Path) -> KeyStore:
    """The store, read with the public key install recorded: no passphrase needed."""
    _, public_key = load_config(home)
    anchor = UntilReadableAnchor(
        keystore.default_anchor(home),
        lambda reason: log.warning("rollback check skipped until your OS keyring can be read "
                                   "(it is locked until you log in): %s", reason),
    )
    store = KeyStore(home, anchor=anchor)
    try:
        store.open_public(public_key)
    except KeyStoreError as exc:
        raise ServiceError(f"your contact list cannot be trusted: {exc}") from exc
    return store


def serve_args(name: str, port: int) -> argparse.Namespace:
    """What ``chatty serve`` would have been given: this relay, with its own certificate."""
    return argparse.Namespace(name=name, port=port, host="0.0.0.0", dir=None, tls_cert=None, tls_key=None,
                              no_tls=False, members=None, open=False, verbose=False)


async def serve_until_moved(home: Path, *, find: Callable[[int], hosting.Address] = hosting.find_address,
                            check_every: float = ADDRESS_CHECK) -> None:
    """Run the relay until it fails, or until your public address changes (then it
    returns, to be started again under the new one)."""
    store = open_store(home)
    relay = cli.own_relay(store, home / "relay")
    if relay is None:
        raise ServiceError("this computer's relay is not set up: run 'chatty-relay install' again")
    address = await asyncio.to_thread(find, relay.port)
    for note in address.notes:
        log.info("%s", note)
    name = _name(address, relay.host)
    if name != relay.host:
        log.warning("your public address is now %s, not %s: friends must set it with: %s (or add your new "
                    "invite: run 'chatty host' once, with your passphrase)", name, relay.host,
                    cli.relay_command(cli.Relay(name, relay.port, relay.fingerprint)))
    args = serve_args(name, relay.port)
    tls, fingerprint = cli.relay_tls(args, store)
    serving = asyncio.create_task(cli._serve(args, cli.LiveMembers(store), tls, fingerprint, store, address))
    watching = asyncio.create_task(_watch_address(name, relay.port, find, check_every))
    try:
        done, _ = await asyncio.wait({serving, watching}, return_when=asyncio.FIRST_COMPLETED)
    finally:
        for task in (serving, watching):
            task.cancel()
        await asyncio.gather(serving, watching, return_exceptions=True)
    if serving in done:
        serving.result()  # the relay's own error, if it had one


def _name(address: hosting.Address, saved: str) -> str:
    """The name to serve as: the public address found, else the saved one."""
    if address.public and address.public != address.local:
        return address.public
    return saved


async def _watch_address(name: str, port: int, find: Callable[[int], hosting.Address], every: float) -> None:
    """Returns when the public address is no longer ``name``; asking also renews the port forwarding."""
    while True:
        await asyncio.sleep(every)
        try:
            address = await asyncio.to_thread(find, port)
        except Exception as exc:  # the network is down, say: try again next time
            log.warning("could not check your address: %s", exc)
            continue
        if _name(address, name) != name:
            log.info("your public address changed to %s: starting the relay again under it", address.public)
            return


def supervise(serve_once: Callable[[], None], *, sleep: Callable[[float], None] = time.sleep,
              clock: Callable[[], float] = time.monotonic, first: float = FIRST_RETRY, most: float = MAX_RETRY,
              rounds: int | None = None) -> None:
    """Run ``serve_once`` again whenever it returns or fails, waiting longer after quick failures."""
    delay = first
    while rounds is None or rounds > 0:
        if rounds is not None:
            rounds -= 1
        started = clock()
        try:
            serve_once()
            log.info("the relay stopped; starting it again")
            delay = first
            continue
        except (KeyboardInterrupt, SystemExit):
            raise
        except Exception as exc:
            log.error("the relay failed: %s", exc, exc_info=not isinstance(exc, (ServiceError, OSError)))
        if clock() - started > 10 * most:  # it had been running fine: this is a new problem
            delay = first
        log.info("starting the relay again in %g s", delay)
        sleep(delay)
        delay = min(2 * delay, most)


def setup_logging(home: Path) -> None:
    folder = service_dir(home)
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    handler = logging.handlers.RotatingFileHandler(folder / LOG_FILE, maxBytes=1_000_000, backupCount=3,
                                                   encoding="utf-8")
    handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
    root = logging.getLogger()
    root.addHandler(handler)
    root.setLevel(logging.INFO)
    with contextlib.suppress(OSError):
        os.chmod(folder / LOG_FILE, 0o600)
    # What the relay prints (its address, your invite) goes there too: nobody reads a console.
    stream = _LogStream(logging.getLogger("chatty.relay.output"))
    sys.stdout = sys.stderr = stream  # type: ignore[assignment]


class _LogStream:
    def __init__(self, logger: logging.Logger):
        self._logger = logger

    def write(self, text: str) -> int:
        for line in text.splitlines():
            if line.strip():
                self._logger.info("%s", line)
        return len(text)

    def flush(self) -> None:
        pass

    def isatty(self) -> bool:
        return False


# --- the commands ----------------------------------------------------------------------

def cmd_install(args) -> None:
    home = args.home
    store = KeyStore(home)
    if not store.exists():
        raise ServiceError("set up Chatty first: run 'chatty setup'")
    print("This makes this computer the always-on relay for you and your contacts: it starts")
    print("when the computer starts (before anyone logs in), keeps the computer from going")
    print("to sleep, and starts again if it stops. Leave the computer plugged in and on.")
    if not args.yes and not cli.confirm("Make this computer the relay?"):
        raise ServiceError("nothing changed")
    identity = cli.unlock(store)
    relay = cli.own_relay(store, home / "relay") or cli.host_relay(store, args.port)
    save_config(home, store.username, identity.public)  # first: the relay may start at once
    try:
        print(register(home, relay.port))
    except ServiceError:
        (service_dir(home) / CONFIG_FILE).unlink(missing_ok=True)
        raise
    print(f"Log: {service_dir(home) / LOG_FILE}. Status: chatty-relay status. To undo: chatty-relay uninstall")
    print("Your invite, with this relay (send it to friends, then compare safety numbers):")
    print(Invite(store.username, identity.public, relay).encode())
    print("Chat on this computer as usual: chatty")


def cmd_uninstall(args) -> None:
    unregister()
    (service_dir(args.home) / CONFIG_FILE).unlink(missing_ok=True)
    print("The relay no longer starts by itself. Your identity, contacts and the relay's certificate are kept;")
    print("run it by hand with 'chatty serve', or set it up again with 'chatty-relay install'.")


def cmd_status(args) -> None:
    home = args.home
    installed = (service_dir(home) / CONFIG_FILE).exists()
    print(f"set up as the relay: {'yes' if installed else 'no'}")
    if installed:
        try:
            relay = cli.own_relay(open_store(home), home / "relay")
        except (ServiceError, KeyStoreError) as exc:
            print(f"cannot read the relay's settings: {exc}")
            relay = None
        if relay is not None:
            print(f"relay: {cli.describe_relay(relay)}")
            print(f"running: {'yes' if listening(relay.port) else 'no'}")
    for line in tail(service_dir(home) / LOG_FILE, 5):
        print(f"  {line}")


def cmd_logs(args) -> None:
    for line in tail(service_dir(args.home) / LOG_FILE, args.lines):
        print(line)


def listening(port: int) -> bool:
    """Whether something on this computer accepts connections on ``port``."""
    import socket
    with contextlib.suppress(OSError), socket.create_connection(("127.0.0.1", port), timeout=2):
        return True
    return False


def tail(path: Path, lines: int) -> list[str]:
    try:
        return path.read_text(encoding="utf-8", errors="replace").splitlines()[-lines:]
    except FileNotFoundError:
        return []


def cmd_run(args) -> None:
    home = args.home
    setup_logging(home)
    load_config(home)  # set up, or say so at once
    log.info("chatty-relay starting (pid %d)", os.getpid())
    signal.signal(signal.SIGTERM, _stop)  # how systems stop a service: end cleanly, awake no more
    try:
        with KeepAwake():
            supervise(lambda: asyncio.run(serve_until_moved(home)))
    finally:
        log.info("chatty-relay stopped")


def _stop(signum: int, frame: object) -> None:
    raise SystemExit(0)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="chatty-relay",
                                     description="This computer as the always-on Chatty relay for you and your friends.")
    parser.add_argument("--home", type=Path, default=cli.default_home(),
                        help="your Chatty home (default: $CHATTY_HOME or ~/.chatty)")
    sub = parser.add_subparsers(metavar="<command>", dest="command")
    p = sub.add_parser("install", help="set this computer up as the relay, started at boot and kept awake")
    p.add_argument("--port", type=cli.port_number, default=cli.DEFAULT_PORT)
    p.add_argument("--yes", action="store_true", help="do not ask whether to go ahead")
    p.set_defaults(func=cmd_install)
    sub.add_parser("uninstall", help="stop starting the relay at boot").set_defaults(func=cmd_uninstall)
    sub.add_parser("status", help="whether the relay is set up, and what it did last").set_defaults(func=cmd_status)
    p = sub.add_parser("logs", help="show what the relay did")
    p.add_argument("-n", "--lines", type=int, default=50)
    p.set_defaults(func=cmd_logs)
    sub.add_parser("run", help="run the relay in the foreground (what the system starts)").set_defaults(func=cmd_run)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(sys.argv[1:] if argv is None else argv)
    if not hasattr(args, "func"):
        parser.print_help()
        return 2
    try:
        args.func(args)
    except (ServiceError, cli.CliError, KeyStoreError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("\nstopped", file=sys.stderr)
        return 130
    return 0


if __name__ == "__main__":
    sys.exit(main())
