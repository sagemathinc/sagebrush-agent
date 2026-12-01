"""A host's signed list of the ways to reach it, sb.host-candidates.v1 (lib/fleet/core/candidates.mjs).

The reading side only: open_host_candidates verifies a list against the publishing host's certificate and, for a
reading host, opens its own sealed section; usable_candidates gives the ordered candidates one dialer may try. A
candidate only says where to dial: the responder's Noise key always comes from the host certificate.
"""

from __future__ import annotations

import re

from .core import canon_text, enc, key_id, parse_canonical, refuse, sha256b64, unb64
from .envelope import body_validator, open_envelope
from .hpke import open_ as hpke_open

HOST_CANDIDATES_TYPE = "sb.host-candidates.v1"
FLEET_LISTEN_PORT = 7780
CANDIDATES_MAX = 16
SEALED_RECIPIENTS_MAX = 32
ADDR_MAX = 256
CANDIDATES_LIFE_MS = 24 * 3600_000
SEALED_PLAIN_MAX = 8192
HOST_CANDIDATES_MAX = 384 * 1024
SKEW = 5 * 60_000
DEFAULT_PORT = {"ws": 80, "wss": 443}

SEG = re.compile(r"[A-Za-z0-9._~-]+")
LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
NUMERIC_LAST = re.compile(r"0x[0-9a-f]*|[0-9]+")
ADDR = re.compile(r"(ws|wss|tcp)://([^/]*)(.*)", re.S)
PRINTABLE = re.compile(r"[\x21-\x7e]+")


def _ipv4(s: str):
    parts = s.split(".")
    if len(parts) != 4:
        return None
    out = bytearray()
    for p in parts:
        if not re.fullmatch(r"0|[1-9][0-9]{0,2}", p) or int(p) > 255:
            return None
        out.append(int(p))
    return bytes(out)


def _ipv6_bytes(s: str):
    if not re.fullmatch(r"[0-9a-f:]+", s) or len(s) > 39:
        return None
    halves = s.split("::")
    if len(halves) > 2:
        return None

    def groups(h):
        return [] if h == "" else h.split(":")

    head = groups(halves[0])
    tail = groups(halves[1]) if len(halves) == 2 else []
    for g in head + tail:
        if not re.fullmatch(r"[0-9a-f]{1,4}", g):
            return None
    n = len(head) + len(tail)
    if (n != 8) if len(halves) == 1 else (n > 7):
        return None
    words = [int(g, 16) for g in head] + [0] * (8 - n) + [int(g, 16) for g in tail]
    return b"".join(w.to_bytes(2, "big") for w in words)


def _ipv6_text(b: bytes) -> str:
    w = [int.from_bytes(b[2 * i:2 * i + 2], "big") for i in range(8)]
    best, best_len, i = -1, 1, 0
    while i < 8:
        if w[i] != 0:
            i += 1
            continue
        j = i
        while j < 8 and w[j] == 0:
            j += 1
        if j - i > best_len:
            best, best_len = i, j - i
        i = j

    def hx(xs):
        return ":".join(format(x, "x") for x in xs)

    return hx(w) if best < 0 else f"{hx(w[:best])}::{hx(w[best + best_len:])}"


def _class4(b: bytes) -> str:
    a, c = b[0], b[1]
    if a == 127:
        return "loopback"
    if a == 0:
        return "unspecified"
    if a == 10 or (a == 172 and 16 <= c <= 31) or (a == 192 and c == 168):
        return "private"
    if a == 100 and 64 <= c <= 127:
        return "cgnat"
    if a == 169 and c == 254:
        return "link-local"
    if a >= 224:
        return "reserved"
    return "public"


def _class6(b: bytes) -> str:
    def zero(lo, hi):
        return all(x == 0 for x in b[lo:hi])

    if zero(0, 16):
        return "unspecified"
    if zero(0, 15) and b[15] == 1:
        return "loopback"
    if zero(0, 10) and b[10] == 0xFF and b[11] == 0xFF:
        return "mapped"
    if zero(0, 12):
        return "reserved"
    if b[0] == 0x00 and b[1] == 0x64 and b[2] == 0xFF and b[3] == 0x9B and (zero(4, 12) or (b[4] == 0 and b[5] == 1)):
        return "nat64"
    if b[0] == 0x20 and b[1] == 0x02:
        return "6to4"
    if (b[0] & 0xFE) == 0xFC:
        return "ula"
    if b[0] == 0xFE and (b[1] & 0xC0) == 0x80:
        return "link-local"
    if b[0] == 0xFF:
        return "reserved"
    return "public"


def parse_addr(addr):
    """A candidate's addr, strictly and in its one canonical spelling: { scheme, host, ip, cls, port, path }."""
    def bad(why):
        refuse("bad_form", f"a candidate addr: {why}")

    if not isinstance(addr, str) or len(addr) > ADDR_MAX:
        bad("at most 256 bytes")
    if not PRINTABLE.fullmatch(addr):
        bad("printable ASCII only")
    m = ADDR.fullmatch(addr)
    if not m:
        bad("scheme://host")
    scheme, authority, path = m.group(1), m.group(2), m.group(3)
    if re.search(r"[@?#]", addr):
        bad("no userinfo, query or fragment")
    if path != "" and (scheme == "tcp" or not all(SEG.fullmatch(s) and s not in (".", "..") for s in path[1:].split("/"))):
        bad("a path of plain, non-empty segments")
    if authority.startswith("["):
        end = authority.find("]")
        if end < 0:
            bad("an unclosed IPv6 literal")
        host, rest = authority[:end + 1], authority[end + 1:]
    else:
        c = authority.find(":")
        host, rest = (authority, "") if c < 0 else (authority[:c], authority[c:])
    port = None
    if rest != "":
        if not re.fullmatch(r":[1-9][0-9]{0,4}", rest) or int(rest[1:]) > 65535:
            bad("a port of 1 to 65535, no leading zero")
        port = int(rest[1:])
        if DEFAULT_PORT.get(scheme) == port:
            bad("the scheme's default port is left out")
    if scheme == "tcp" and port is None:
        bad("tcp needs a port")
    ip = None
    if host.startswith("["):
        ip = _ipv6_bytes(host[1:-1])
        if ip is None or _ipv6_text(ip) != host[1:-1]:
            bad("an IPv6 literal in RFC 5952 form")
        cls = _class6(ip)
    elif re.fullmatch(r"[0-9.]+", host):
        ip = _ipv4(host)
        if ip is None:
            bad("a dotted-quad IPv4 literal")
        cls = _class4(ip)
    elif host == "localhost" or host.endswith(".localhost"):
        cls = "loopback"
    else:
        labels = host.split(".")
        if len(host) > 253 or len(labels) < 2 or not all(LABEL.fullmatch(x) for x in labels) or NUMERIC_LAST.fullmatch(labels[-1]):
            bad("a lowercase DNS name of two or more labels")
        cls = "name"
    return {"scheme": scheme, "host": host, "ip": ip, "cls": cls, "port": port, "path": path}


KIND_HOSTS = {
    "private": ("private", "cgnat", "ula"),
    "tailnet": ("name", "cgnat", "ula"),
    "tunnel": ("name", "public"),
    "url": ("name", "public", "private", "cgnat", "ula"),
}


def _check_candidate(c, audience):
    def bad(why):
        refuse("bad_form", why)

    if c["audience"] != audience:
        bad(f"a {c['audience']} candidate in the {audience} section")
    a = parse_addr(c["addr"])
    hosts = ("name", "public") if audience == "host" and c["kind"] == "url" else KIND_HOSTS[c["kind"]]
    if a["cls"] not in hosts:
        bad("a loopback address is never a signed candidate" if a["cls"] == "loopback" else f"a {a['cls']} host in a {c['kind']} candidate")
    if (c["kind"] == "private") != ("net" in c):
        bad("net exactly on a private candidate")
    if c["proto"] == "wss" and a["scheme"] != "wss":
        bad("proto wss is a wss:// addr")
    if c["proto"] == "wss+noise" and a["scheme"] == "tcp":
        bad("proto wss+noise is a ws:// or wss:// addr")
    if c["proto"] == "tcp+noise" and (a["scheme"] != "tcp" or c["kind"] == "url"):
        bad("proto tcp+noise is a tcp:// addr, never a url candidate")
    if a["scheme"] == "ws" and c["kind"] != "private":
        bad("ws:// only on a private network")
    if audience == "browser" and (c["proto"] != "wss" or c["kind"] not in ("tunnel", "url")):
        bad("a browser tries only wss tunnels and URLs")
    return a


def _check_section(items, audience):
    if len(items) > CANDIDATES_MAX:
        refuse("bad_form", "at most 16 candidates")
    seen = set()
    for c in items:
        _check_candidate(c, audience)
        if c["addr"] in seen:
            refuse("bad_form", "an addr twice")
        seen.add(c["addr"])


def _seal_info(b, to) -> bytes:
    return enc("sagebrush.host-candidates.v1\n" + canon_text({"fleet": b["fleet"], "aud": b["aud"], "host": b["host"], "cert": b["cert"], "rev": b["rev"], "to": to}))


def _check_header(b):
    if not (b["at_ms"] < b["not_after_ms"] and b["not_after_ms"] - b["at_ms"] <= CANDIDATES_LIFE_MS):
        refuse("bad_form", "a list lives at most 24 hours")
    _check_section(b["candidates"], "browser")
    to = set()
    for s in b["sealed"]:
        if s["to"] == b["host"]:
            refuse("bad_form", "a host seals nothing to itself")
        if s["to"] in to:
            refuse("bad_form", "a peer twice")
        to.add(s["to"])


def open_host_candidates(data: bytes, ctx):
    """ctx: { aud, fleet, cert, host_revoked(cert), now, current: { rev, bytes } | None, self?: { host, enc_key } }.
    Returns { body, browser, host, hash } (see lib/fleet/core/candidates.mjs, the same checks in the same order)."""
    if len(data) > HOST_CANDIDATES_MAX:
        refuse("limit", "a list over its bound")
    cert = ctx["cert"]

    def resolve_key(signer, t, body):
        if t != HOST_CANDIDATES_TYPE:
            refuse("bad_form", "another type")
        body_validator("host-candidates")(body)
        if signer["kind"] != "host" or signer["id"] != cert["body"]["host"] or body["host"] != signer["id"]:
            refuse("bad_signature")
        if signer["key"] != key_id("ed25519", cert["sign_raw"]):
            refuse("bad_signature", "not the certified host key")
        return cert["sign_raw"]

    env = open_envelope(data, {"aud": ctx["aud"], "fleet": ctx["fleet"], "resolve_key": resolve_key})
    b = env["body"]
    if b["cert"] != cert["hash"]:
        refuse("not_granted", "a list under another certificate than the host's current one")
    if ctx["host_revoked"](cert) is not False:
        refuse("host_revoked", "the host's certificate is revoked")
    _check_header(b)
    if ctx["now"] < b["at_ms"] - SKEW or ctx["now"] >= b["not_after_ms"]:
        refuse("grant_expired", "outside the list's window")
    cur = ctx.get("current")
    if cur and (b["rev"] < cur["rev"] or (b["rev"] == cur["rev"] and bytes(data) != bytes(cur["bytes"]))):
        refuse("stale_generation", "not above the list held")
    host = []
    me = ctx.get("self")
    mine = next((s for s in b["sealed"] if me and s["to"] == me["host"]), None)
    if mine is not None:
        ct = unb64(mine["ct"])
        if len(ct) > SEALED_PLAIN_MAX + 16:
            refuse("limit", "a sealed section over its bound")
        pt = hpke_open(me["enc_key"], unb64(mine["enc"], 32), _seal_info(b, mine["to"]), b"", ct)
        host = parse_canonical(pt, SEALED_PLAIN_MAX)
        body_validator("host_candidate_list")(host)
        _check_section(host, "host")
    return {"body": b, "browser": b["candidates"], "host": host, "hash": sha256b64(env["signed"])}


def _parse_cidr(s):
    def bad():
        refuse("bad_form", "a CIDR is <address>/<bits>")

    m = re.fullmatch(r"([0-9a-f.:]+)/(0|[1-9][0-9]{0,2})", s) if isinstance(s, str) else None
    if not m:
        bad()
    ip = None
    if ":" in m.group(1):
        b = _ipv6_bytes(m.group(1))
        if b is not None and _ipv6_text(b) == m.group(1):
            ip = b
    else:
        ip = _ipv4(m.group(1))
    bits = int(m.group(2))
    if ip is None or bits > len(ip) * 8:
        bad()
    return ip, bits


def _in_cidr(ip: bytes, net) -> bool:
    base, bits = net
    if len(ip) != len(base):
        return False
    for i in range(bits):
        if ((ip[i >> 3] ^ base[i >> 3]) >> (7 - (i & 7))) & 1:
            return False
    return True


TAILNET = None  # (set below, once _parse_cidr exists)
LOCAL_CLASSES = {"private", "cgnat", "ula"}
NEVER_DIAL = {"loopback", "unspecified", "link-local", "reserved", "mapped", "nat64", "6to4"}


def _class_of(ip: bytes) -> str:
    return _class4(ip) if len(ip) == 4 else _class6(ip)


def _address_allowed(c, ip, port, opts, cidrs) -> bool:
    """The SSRF rule by address class (see addressAllowed in candidates.mjs)."""
    cls = _class_of(ip)
    if cls in NEVER_DIAL:
        return False
    if cls not in LOCAL_CLASSES:
        return cls == "public"
    if port != FLEET_LISTEN_PORT:
        return False
    if c["kind"] == "tailnet":
        return any(_in_cidr(ip, n) for n in TAILNET)
    return isinstance(opts.get("net"), str) and c.get("net") == opts["net"] and any(_in_cidr(ip, n) for n in cidrs)


def _port_of(a):
    return a["port"] if a["port"] is not None else DEFAULT_PORT.get(a["scheme"])


def usable_candidates(lst, opts):
    """The ordered candidates one dialer may try (never reordered). opts: { role: "browser" | "host", net?, cidrs? }."""
    role = (opts or {}).get("role")
    if role == "browser":
        return [c for c in lst["browser"] if c["audience"] == "browser" and c["proto"] == "wss" and parse_addr(c["addr"])["scheme"] == "wss"]
    if role != "host":
        refuse("bad_form", "a role is browser or host")
    cidrs = [_parse_cidr(x) for x in opts.get("cidrs") or []]
    out = []
    for c in lst["host"]:
        if c["audience"] != "host":
            continue
        a = parse_addr(c["addr"])
        if (c["kind"] != "private") if a["ip"] is None else _address_allowed(c, a["ip"], _port_of(a), opts, cidrs):
            out.append(c)
    return out


def dial_allowed(c, ip, opts=None) -> bool:
    """Whether a host may connect to `ip` (the resolved address it actually connects to, 4 or 16 bytes) for candidate c.
    The caller connects to exactly this address, with no second lookup (DNS rebinding)."""
    opts = opts or {}
    if not isinstance(ip, (bytes, bytearray)) or len(ip) not in (4, 16):
        refuse("bad_form", "an address is 4 or 16 bytes")
    a = parse_addr(c["addr"])
    if a["ip"] is not None and bytes(a["ip"]) != bytes(ip):
        return False
    return _address_allowed(c, bytes(ip), _port_of(a), opts, [_parse_cidr(x) for x in opts.get("cidrs") or []])


def parse_ip(text):
    """An address's canonical text (dotted quad, or RFC 5952 IPv6 without brackets) to its bytes."""
    b = None
    if isinstance(text, str):
        b = _ipv6_bytes(text) if ":" in text else _ipv4(text)
    if b is None or (len(b) == 16 and _ipv6_text(b) != text):
        refuse("bad_form", "an address in canonical text")
    return b


TAILNET = (_parse_cidr("100.64.0.0/10"), _parse_cidr("fd7a:115c:a1e0::/48"))
