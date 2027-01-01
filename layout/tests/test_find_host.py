"""A remote display's computer at another address (ft_findhost; ft-layout remote find|learn, and host NAME
address=): found by its certificate's key, its sign-in and displays moved. The computers are TLS servers
on loopback addresses, avahi-browse's answer and ft-screens are stand-ins; no headset.

  python3 layout/tests/test_find_host.py
"""
import importlib.util
import json
import os
import pathlib
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import unittest

LAYOUT = pathlib.Path(__file__).resolve().parents[1]
sys.path[:0] = [str(LAYOUT.parent / "conf"), str(LAYOUT)]
import ft_findhost as fh  # noqa: E402
import ft_hostapi  # noqa: E402

OLD, NEW, ELSE = "127.0.0.21", "127.0.0.22", "127.0.0.23"


def free_port():
    """A GameStream HTTP port whose HTTPS (-5) and Web UI (+1) ports nothing has."""
    for port in range(21989, 32000, 100):
        try:
            for p in (port - 5, port + 1):
                with socket.socket() as s:
                    s.bind(("", p))
            return port
        except OSError:
            continue
    raise RuntimeError("no free ports")


class Computer:
    """A computer's Web UI (or only its GameStream HTTPS) at `address`. sent: what came after the handshake."""
    def __init__(self, cert, address, port, web_ui=True):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(*cert)
        self.sock = socket.create_server((address, port + 1 if web_ui else port - 5))
        self.sent, self.asked = b"", 0

        def serve():
            while True:
                try:
                    s, _ = self.sock.accept()
                except OSError:
                    return
                self.asked += 1
                try:
                    with ctx.wrap_socket(s, server_side=True) as tls:
                        tls.settimeout(2)
                        self.sent += tls.recv(100)
                except OSError:
                    pass
        self.thread = threading.Thread(target=serve, daemon=True)
        self.thread.start()

    def off(self):
        self.sock.shutdown(socket.SHUT_RDWR)
        self.sock.close()
        self.thread.join(3)


class Screens:
    """ft-screens' socket, with these remote screens."""
    def __init__(self, running):
        self.running, self.asked = running, []

    def ask(self, text, timeout=10.0):
        self.asked.append(text)
        return f"ok {len(self.running)}" + "".join(f" {n}:c:lost:1x1" for n in self.running) if text == "remotes" else "ok"


class FindHost(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.certs = tempfile.TemporaryDirectory()
        cls.cert = {}
        for name in ("pc", "other"):
            crt, key = (os.path.join(cls.certs.name, f"{name}.{e}") for e in ("crt", "key"))
            subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=Sunshine Gamestream Host",
                            "-days", "2", "-keyout", key, "-out", crt], check=True, capture_output=True)
            with open(crt) as f:
                cls.cert[name] = (crt, key, ft_hostapi.spki_pin(ssl.PEM_cert_to_DER_cert(f.read())))
        cls.port = free_port()

    @classmethod
    def tearDownClass(cls):
        cls.certs.cleanup()

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = pathlib.Path(tmp.name)
        spec = importlib.util.spec_from_file_location("find_host_layout", LAYOUT / "ft_layout.py")
        self.m = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = self.m
        self.addCleanup(sys.modules.pop, spec.name, None)
        spec.loader.exec_module(self.m)
        self.m.CONF_PATH = str(self.tmp / "frametop.conf")
        self.m.LAYOUT_PATH = str(self.tmp / "layout.json")
        self.m.LOCK_PATH = str(self.tmp / "ft-layout.lock")
        self.said = []
        self.m.log = self.said.append
        self.screens = Screens([101, 102])
        self.m.screens_socket = lambda: self.screens
        self.hosts = self.tmp / "hosts"
        self.hosts.mkdir()
        for module, name, value in ((ft_hostapi, "TOKEN_DIR", str(self.hosts)), (ft_hostapi, "GAMESTREAM_PORT", self.port),
                                    (fh, "LOCK", str(self.tmp / "find.lock")), (fh, "browse", self.browse)):
            self.addCleanup(setattr, module, name, getattr(module, name))
            setattr(module, name, value)
        self.announced, self.browsed = [], 0

    def browse(self):
        self.browsed += 1
        return [(a, self.port) for a in self.announced]

    def computer(self, who, address, web_ui=True):
        c = Computer(self.cert[who][:2], address, self.port, web_ui)
        self.addCleanup(lambda: c.sock.fileno() != -1 and c.off())
        return c

    def keep(self, address, who, kind="pin", **more):
        (self.hosts / f"{address}.{kind}").write_text(self.cert[who][2] + "\n")
        for name, text in more.items():
            (self.hosts / f"{address}{name.replace('_', '-', 1).replace('_', '.')}").write_text(text)

    def host(self, name="PC", address=OLD, **more):
        return {"name": name, "address": address, "displays": [
            {"id": f"{name}-a", "client": f"{name}-1", "app": "Desktop", "size": [2560, 1440], "pos": [1, 2, 3], "pin": None}], **more}

    def save(self, *hosts, **more):
        self.m.save_layout({"hosts": list(hosts), **more})

    def layout(self):
        with open(self.m.LAYOUT_PATH) as f:
            return json.load(f)

    def files(self):
        return sorted(os.listdir(self.hosts))

    def find(self, target=OLD):
        self.m.remote_command(["find", target])

    def starts(self):
        return [a for a in self.screens.asked if " start " in a]

    # --- finding ---

    def test_it_moves_with_its_sign_in_and_displays(self):
        profiles = {"desk": {"remote": {"PC-a": {"pos": [0, 0, -1]}}}}
        self.save(self.host(mic=True), profiles=profiles)
        self.keep(OLD, "pc", **{"_48989_token": "window token", "_48989_pin": "window pin"})
        (self.hosts / f"{OLD}.token").write_text("token")
        new = self.computer("pc", NEW)
        self.announced = [NEW]
        self.find(f"{OLD}:48089")
        h = self.layout()["hosts"][0]
        self.assertEqual((h["address"], h["first_address"], h["mic"]), (NEW, OLD, True))
        self.assertEqual(h["displays"][0]["pos"], [1, 2, 3])
        self.assertEqual(self.layout()["profiles"], profiles)
        self.assertEqual(self.files(), sorted(f"{NEW}{e}" for e in (".pin", ".token", "-48989.pin", "-48989.token")))
        self.assertEqual((self.hosts / f"{NEW}.token").read_text(), "token")
        self.assertEqual((self.hosts / f"{NEW}.token").stat().st_mode & 0o777, 0o600)
        self.assertEqual(len(self.starts()), 1)
        self.assertIn(f"PC-1 {NEW} Desktop", self.starts()[0])
        self.assertIn(f"was={OLD} PC: ", self.starts()[0])
        self.assertTrue(any(a.startswith("notice 4 PC has a new address|") for a in self.screens.asked))
        self.assertEqual(new.sent, b"")   # the handshake alone: no login, token or PIN

    def test_another_computer_is_never_taken_for_it(self):
        self.save(self.host())
        self.keep(OLD, "pc")
        other = self.computer("other", NEW)
        self.announced = [NEW]
        self.find()
        self.assertEqual((self.layout()["hosts"][0]["address"], self.files()), (OLD, [f"{OLD}.pin"]))
        self.assertEqual((self.screens.asked, other.sent), ([], b""))

    def test_another_computer_at_its_old_address(self):
        self.save(self.host())
        self.keep(OLD, "pc")
        self.computer("other", OLD)
        self.computer("pc", NEW)
        self.announced = [OLD, NEW]
        self.find()
        self.assertEqual(self.layout()["hosts"][0]["address"], NEW)

    def test_one_that_is_still_there_stays(self):
        # Ethernet and Wi-Fi both on, its streams failing for another reason: no search, no move.
        self.save(self.host())
        self.keep(OLD, "pc")
        self.computer("pc", OLD)
        self.computer("pc", NEW)
        self.announced = [NEW]
        self.find()
        self.assertEqual((self.layout()["hosts"][0]["address"], self.browsed), (OLD, 0))

    def test_two_addresses_are_one_computer(self):
        self.save(self.host())
        self.keep(OLD, "pc")
        self.computer("pc", NEW)
        self.computer("pc", ELSE)
        self.announced = [NEW, ELSE]
        self.find()
        self.assertIn(self.layout()["hosts"][0]["address"], (NEW, ELSE))
        self.assertEqual(len(self.files()), 1)

    def test_off_changes_nothing(self):
        self.save(self.host())
        self.keep(OLD, "pc")
        before = self.layout()
        self.find()
        self.assertEqual((self.layout(), self.files(), self.screens.asked, self.said), (before, [f"{OLD}.pin"], [], []))

    def test_who_is_not_looked_for(self):
        self.computer("pc", NEW)
        self.announced = [NEW]
        for h, kept in ((self.host(), False), (self.host(kind="apple"), True), (self.host(route="dongle"), True),
                        (self.host(address="pc.example"), True)):
            self.save(h)
            for f in self.hosts.iterdir():
                f.unlink()
            if kept:
                self.keep(h["address"], "pc")
            self.find(h["address"])
            self.assertEqual((self.layout()["hosts"][0]["address"], self.browsed), (h["address"], 0), h)

    def test_addresses_given_out_anew(self):
        # Two computers changed places: each has the other's old address, and its sign-in files' names.
        self.save(self.host(), self.host("Mac", NEW, kind="sunshine"))
        self.keep(OLD, "pc", _48989_token="the PC's")
        self.keep(NEW, "other")
        self.computer("pc", NEW)
        self.computer("other", OLD)
        self.announced = [OLD, NEW]
        self.find()
        self.assertEqual([h["address"] for h in self.layout()["hosts"]], [NEW, OLD])
        self.assertEqual(self.files(), sorted([f"{OLD}.pin", f"{NEW}.pin", f"{NEW}-48989.token"]))
        self.assertEqual(ft_hostapi.first_word(self.hosts / f"{NEW}.pin"), self.cert["pc"][2])
        self.assertEqual(ft_hostapi.first_word(self.hosts / f"{OLD}.pin"), self.cert["other"][2])

    def test_another_hosts_address_is_not_taken(self):
        # That one is off, or a Mac: its sign-in is kept under the address, so nothing is written over.
        for other in (self.host("Mac", NEW, kind="apple"), self.host("Off", NEW)):
            self.save(self.host(), other)
            self.keep(OLD, "pc")
            self.keep(NEW, "other")
            c = self.computer("pc", NEW)
            self.announced = [NEW]
            self.said.clear()
            self.find()
            self.assertEqual([h["address"] for h in self.layout()["hosts"]], [OLD, NEW])
            self.assertEqual(ft_hostapi.first_word(self.hosts / f"{NEW}.pin"), self.cert["other"][2])
            self.assertIn("not moved", self.said[0])
            c.off()

    def test_a_save_that_fails_leaves_it_as_it_was(self):
        self.save(self.host())
        self.keep(OLD, "pc")
        self.computer("pc", NEW)
        self.announced = [NEW]

        def refuse(layout):
            raise self.m.LayoutFileError("locked")
        self.m.save_layout = refuse
        with self.assertRaises(self.m.LayoutFileError):
            self.find()
        self.assertEqual((self.layout()["hosts"][0]["address"], self.files()), (OLD, [f"{OLD}.pin"]))

    def test_moved_twice_keeps_the_first_address(self):
        self.save(self.host(address=ELSE, first_address=OLD))
        self.keep(ELSE, "pc")
        self.computer("pc", NEW)
        self.announced = [NEW]
        self.find(ELSE)
        self.assertEqual(self.layout()["hosts"][0]["first_address"], OLD)
        self.assertEqual(self.m.was_key({"address": OLD, "first_address": OLD}), "")   # back where it was

    # --- a computer paired by PIN ---

    def test_a_pin_host_is_learnt_then_found(self):
        self.save(self.host(kind="pin"))
        c = self.computer("pc", OLD, web_ui=False)
        self.m.remote_command(["learn", OLD])
        self.assertEqual(self.files(), [f"{OLD}.id"])
        self.assertEqual((self.hosts / f"{OLD}.id").stat().st_mode & 0o777, 0o600)
        asked = c.asked
        self.m.remote_command(["learn", OLD])   # kept already: not asked again
        self.assertEqual(c.asked, asked)
        c.off()
        self.computer("pc", NEW, web_ui=False)
        self.announced = [NEW]
        self.find()
        self.assertEqual((self.layout()["hosts"][0]["address"], self.files()), (NEW, [f"{NEW}.id"]))

    def test_no_key_is_learnt_for_a_mac_or_a_stranger(self):
        self.save(self.host(kind="apple"))
        self.computer("pc", OLD)
        self.computer("pc", NEW)
        self.m.remote_command(["learn", OLD])
        self.m.remote_command(["learn", NEW])
        self.assertEqual(self.files(), [])

    # --- by hand ---

    def test_by_hand(self):
        self.save(self.host())
        self.keep(OLD, "pc")
        self.m.remote_command(["host", "PC", f"address={NEW}"])   # off: taken at its word
        self.assertEqual((self.layout()["hosts"][0]["address"], self.files()), (NEW, [f"{NEW}.pin"]))
        self.assertEqual(len(self.starts()), 1)

    def test_by_hand_to_another_computer_is_refused(self):
        self.save(self.host(), self.host("Other", ELSE))
        self.keep(OLD, "pc")
        self.computer("other", NEW)
        for address, why in ((NEW, "is another computer"), (ELSE, "Other has the address"), ("a b", "host name or an IP")):
            with self.assertRaisesRegex(RuntimeError, why):
                self.m.remote_command(["host", "PC", f"address={address}"])
        self.assertEqual(self.layout()["hosts"][0]["address"], OLD)

    def test_by_hand_for_a_mac(self):
        self.save(self.host(kind="apple"))
        (self.hosts / f"{OLD}.apple").write_text("login")
        self.m.remote_command(["host", "PC", f"address={NEW}"])
        self.assertEqual(self.files(), [f"{NEW}.apple"])


class Browse(unittest.TestCase):
    def test_what_counts(self):
        row = "=;{};{};PC\\032\\0352;_nvstream._tcp;local;pc.local;{};{};"
        text = "\n".join(["+;wlan0;IPv4;PC;_nvstream._tcp;local", row.format("wlan0", "IPv4", "192.0.2.7", 47989),
                          row.format("wlan0", "IPv4", "192.0.2.7", 48089), row.format("eth0", "IPv4", "192.0.2.7", 48089),
                          row.format("wlan0", "IPv6", "fe80::1", 47989), row.format("lo", "IPv4", "127.0.0.1", 47989),
                          row.format("wlanap", "IPv4", "10.35.78.20", 47989), row.format("tailscale0", "IPv4", "100.64.0.2", 47989)])
        self.assertEqual(fh.parse_browse(text), [("192.0.2.7", 47989), ("192.0.2.7", 48089)])

    def test_targets(self):
        self.assertEqual(fh.split_target("192.0.2.7:48089"), ("192.0.2.7", 48089))
        self.assertEqual(fh.split_target("192.0.2.7"), ("192.0.2.7", ft_hostapi.GAMESTREAM_PORT))
        self.assertEqual(fh.split_target("fe80::1"), ("fe80::1", ft_hostapi.GAMESTREAM_PORT))


if __name__ == "__main__":
    unittest.main()
