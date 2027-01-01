"""A remote display's computer got another address (DHCP, or Wi-Fi instead of Ethernet): find it again
and move what's kept for it (docs/remote-displays.md, "A computer whose address changes").

A computer is known by its certificate's public key, which Vibepollo and Sunshine keep in a file and
show on both their HTTPS ports: not by its name or its GameStream uniqueid, which anything can say,
nor a MAC address, which goes with the network adapter. The key is the pin from signing in
(ADDRESS.pin), or for a computer paired by PIN the one it showed while a stream from it was live
(ADDRESS.id, `remote learn`). Only the TLS handshake is needed to read it: no login, token or PIN goes
to a computer that hasn't shown it.

ft-screens (screens/remote.c) runs these in the background:
  ft-layout remote find ADDRESS[:PORT]   its streams can't reach it, twice running
  ft-layout remote learn ADDRESS[:PORT]  a stream is live, and no key is kept for it
and `ft-layout remote host NAME address=ADDRESS` moves one by hand.

A Mac's Screen Sharing (kind "apple") has no such key, so only the last one moves it. A host added by
name keeps its name: that's the resolver's to follow.

L is ft_layout (its layout, its socket to ft-screens, its stream helpers), passed in.
"""
import concurrent.futures
import fcntl
import ipaddress
import os
import re
import socket
import ssl
import subprocess
import tempfile

import ft_hostapi
from fthost import host_command

LOCK = os.path.join(os.environ.get("XDG_RUNTIME_DIR") or "/tmp", "frametop-find-host.lock")
ANSWER_S = 2.0
ADDRESS_RE = r"[A-Za-z0-9.:-]{1,64}"


def split_target(target):
    """("192.0.2.7", 48089) from "192.0.2.7:48089"; port 47989 when it has none."""
    address, colon, port = target.rpartition(":")
    if colon and ":" not in address and port.isdigit():
        return address, int(port)
    return target, ft_hostapi.GAMESTREAM_PORT


def is_ipv4(address):
    try:
        return ipaddress.ip_address(address).version == 4
    except ValueError:
        return False


# --- the key a computer is known by ---

def id_path(address):
    return os.path.join(ft_hostapi.TOKEN_DIR, f"{address}.id")


def known_key(address):
    """The key kept for the computer at `address`, or ""."""
    return ft_hostapi.first_word(ft_hostapi.pin_path(address)) or ft_hostapi.first_word(id_path(address))


def key_at(address, port, timeout=ANSWER_S):
    """The key the GameStream host on HTTP `port` shows, or "": on its Web UI's port, or its own HTTPS
    one (a host without a Web UI). The same certificate is on both."""
    ctx = ssl.create_default_context()
    ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE  # self-signed: the key is what's compared
    for p in (port + 1, port - 5):
        try:
            with socket.create_connection((address, p), timeout=timeout) as s, ctx.wrap_socket(s) as tls:
                return ft_hostapi.spki_pin(tls.getpeercert(binary_form=True))
        except (OSError, ValueError, subprocess.SubprocessError):
            continue
    return ""


def ports_of(host):
    """The HTTP ports its displays' instances are on, the usual one first."""
    own = {int(d["port"]) for d in host.get("displays", []) if d.get("port")}
    return [ft_hostapi.GAMESTREAM_PORT] + sorted(own - {ft_hostapi.GAMESTREAM_PORT})


def shows(address, ports, key):
    """Whether the computer at `address` shows `key`: True, False (only other keys), None (no answer)."""
    with concurrent.futures.ThreadPoolExecutor(8) as pool:
        keys = {k for k in pool.map(lambda p: key_at(address, p), ports) if k}
    return key in keys if keys else None


# --- the network ---

def parse_browse(text):
    """avahi-browse -rpt _nvstream._tcp -> [(address, port)] on the home network, each once. A dongle's
    (wlanap, the Frame's own hotspot) is a host's "direct" address, not its own."""
    out = []
    for line in text.splitlines():
        f = line.split(";")
        if len(f) < 9 or f[0] != "=" or f[2] != "IPv4" or f[1] in ("lo", "wlanap") or f[1].startswith("tailscale"):
            continue
        if is_ipv4(f[7]) and f[8].isdigit() and (f[7], int(f[8])) not in out:
            out.append((f[7], int(f[8])))
    return out


def browse():
    try:
        r = subprocess.run(host_command("avahi-browse", "-rpt", "_nvstream._tcp"), capture_output=True, text=True,
                           timeout=10)
    except (OSError, subprocess.SubprocessError):
        return []
    return parse_browse(r.stdout)


def keys_on_network():
    """{key: address} of the GameStream hosts that announce themselves. A computer on Ethernet and Wi-Fi
    both is at the address that answered first."""
    found = {}
    with concurrent.futures.ThreadPoolExecutor(16) as pool:
        asked = {pool.submit(key_at, a, p): a for a, p in browse()}
        for done in concurrent.futures.as_completed(asked):
            if done.result():
                found.setdefault(done.result(), asked[done])
    return found


# --- moving ---

def plan(hosts, address, network, log=lambda text: None):
    """{old address: new one} for the host at `address`, and for any other whose place it takes and that
    moved too (the router gave addresses out anew). network() -> keys_on_network()."""
    follow = {h["address"]: h for h in hosts if h.get("kind") != "apple" and is_ipv4(h.get("address", "")) and
              known_key(h["address"])}
    if address not in follow:
        return {}
    gone = lambda a: not shows(a, ports_of(follow[a]), known_key(a))
    if not gone(address):
        return {}  # it's there: its streams fail for another reason
    at = network()
    moves, todo = {}, [address]
    while todo:
        old = todo.pop()
        new = at.get(known_key(old))
        if old in moves or not new or new == old:
            continue
        moves[old] = new
        if new in follow and gone(new):
            todo.append(new)
    # The sign-ins are kept by address, so no two hosts can have one: one that stays keeps its own.
    have = {h.get("address") for h in hosts}
    while True:
        bad = [o for o, n in moves.items() if (n in have and n not in moves) or list(moves.values()).count(n) > 1]
        if not bad:
            return moves if address in moves else {}
        for o in bad:
            if o == address:
                log(f"the computer that was at {o} is at {moves[o]} now, which another one in Remote Displays has: not moved")
            del moves[o]


def kept_files(address):
    """What's kept for an address, and for its instances' own ports: [(file name, what follows the address)]."""
    try:
        names = os.listdir(ft_hostapi.TOKEN_DIR)
    except OSError:
        return []
    return [(n, n[len(address):]) for n in names
            if n.startswith(address) and re.fullmatch(r"(-\d{1,5})?\.(token|pin|id|apple)", n[len(address):])]


def _write(path, data):
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path), prefix=".moving-")  # 0600
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        os.replace(tmp, path)
    except BaseException:
        os.unlink(tmp)
        raise


def move(L, moves):
    """The hosts at the addresses in `moves` are at their new ones from now on: copies of their sign-ins,
    then the layout, then the old files go, so one that's cut short still has all it needs at the old
    address. The layout as saved."""
    with L.editing_panels():
        layout = L.load_layout()
        hosts = [h for h in layout.get("hosts", []) if h.get("address") in moves]
        kept = {old: [] for old in moves}
        for old in moves:
            for name, rest in kept_files(old):
                with open(os.path.join(ft_hostapi.TOKEN_DIR, name), "rb") as f:
                    kept[old].append((name, rest, f.read()))
        before = {name for files in kept.values() for name, _, _ in files}
        made = set()
        try:
            for old, files in kept.items():
                for _, rest, data in files:
                    made.add(moves[old] + rest)
                    _write(os.path.join(ft_hostapi.TOKEN_DIR, moves[old] + rest), data)
            for h in hosts:
                h.setdefault("first_address", h["address"])   # (ft_layout.was_key)
                h["address"] = moves[h["address"]]
            L.save_layout(layout)
        except BaseException:
            for name in made - before:
                _remove(name)
            raise
        for name in before - made:
            _remove(name)
    return layout


def _remove(name):
    try:
        os.remove(os.path.join(ft_hostapi.TOKEN_DIR, name))
    except OSError:
        pass


def restart(L, layout, addresses, notice=False):
    """The streams of the hosts at `addresses` start over there, their panels where they are."""
    try:
        sock = L.screens_socket()
        running = L.remotes_running(sock) or {}
        for n, h, d in L.remote_displays(layout):
            if h.get("address") in addresses and n in running and not d.get("off"):
                L.start_remote(sock, n, h, d)
                L.log(f"{d['id']}: starting over at {h['address']}")
        if notice:
            for h in layout.get("hosts", []):
                if h.get("address") in addresses:
                    sock.ask(f"notice 4 {h.get('name') or h['address']} has a new address|Reconnecting its displays")
    except RuntimeError as e:
        L.log(f"saved; not applied now: {e}")


# --- the commands ---

def find(L, target):
    """ft-layout remote find ADDRESS[:PORT]. One at a time: a host's displays all lose it together."""
    with open(LOCK, "w") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return
        address, _ = split_target(target)
        hosts = L.load_layout().get("hosts", [])
        if any(h.get("address") == address and h.get("route") == "dongle" for h in hosts):
            return  # only its dongle will do
        moves = plan(hosts, address, keys_on_network, L.log)
        if not moves:
            return
        names = {h.get("address"): h.get("name") for h in hosts}
        layout = move(L, moves)
        for old, new in moves.items():
            L.log(f"{names.get(old) or old} is at {new} now (was {old}): its key is the one kept for it")
        restart(L, layout, set(moves.values()), notice=True)


def learn(L, target):
    """ft-layout remote learn ADDRESS[:PORT]: the key of a host a stream is live from."""
    address, port = split_target(target)
    host = next((h for h in L.load_layout().get("hosts", []) if h.get("address") == address), None)
    if host is None or host.get("kind") == "apple" or known_key(address):
        return
    key = key_at(address, port)
    if key:
        os.makedirs(ft_hostapi.TOKEN_DIR, mode=0o700, exist_ok=True)
        _write(id_path(address), (key + "\n").encode())
        L.log(f"{host.get('name') or address}: its key is kept, to find it at another address")


def set_address(L, name, new):
    """ft-layout remote host NAME address=ADDRESS."""
    hosts = L.load_layout().get("hosts", [])
    host = next((h for h in hosts if h.get("name") == name), None)
    if host is None:
        raise RuntimeError(f"no host called {name!r}")
    if not re.fullmatch(ADDRESS_RE, new):
        raise RuntimeError("remote host: address= is a host name or an IP address")
    old = host.get("address", "")
    if new == old:
        return
    other = next((h for h in hosts if h is not host and h.get("address") == new), None)
    if other:
        raise RuntimeError(f"{other.get('name')} has the address {new}")
    key = known_key(old) if host.get("kind") != "apple" else ""
    if key and shows(new, ports_of(host), key) is False:
        raise RuntimeError(f"{new} is another computer: its key isn't the one {name} had. If Vibepollo or Sunshine was "
                           "installed again, remove the host and add it again.")
    layout = move(L, {old: new})
    L.log(f"{name} is at {new} now (was {old})")
    restart(L, layout, {new})
