"""Input validation and outbound-URL construction.

Two rules drive this module:

1. Nothing that comes from a peer roster or a JSON body reaches a socket or a
   file without passing through a ``normalize_*`` function.
2. Whether an address may be *dialled* is decided in one place, in
   :func:`build_target_url`, so policy cannot drift between the heartbeat,
   the broadcast and the registration paths.
"""

from __future__ import annotations

import ipaddress
import re
import socket
from typing import Any

from .errors import ValidationError

# Bot identifiers are printed by the agent as "<hostname>_<mac suffix>" and are
# also plain IPs / hostnames merged from peer rosters.
IDENTIFIER_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.:\-]{0,254}$")
# Anything used to build an outbound URL must look like a host[:port].
HOST_RE = re.compile(r"^[A-Za-z0-9_]([A-Za-z0-9_.\-]{0,251}[A-Za-z0-9_])?$")

# I2P destinations are resolved by the router's HTTP proxy, not by us.
I2P_SUFFIXES = (".i2p", ".b32.i2p")

# Metadata services of the common cloud providers.
_METADATA_IPS = frozenset(
    ipaddress.ip_address(ip)
    for ip in ("169.254.169.254", "169.254.170.2", "100.100.100.200", "192.0.0.192")
)


def normalize_identifier(value: Any, what: str = "identifier") -> str:
    """Return a cleaned bot identifier, or raise :class:`ValidationError`."""
    if not isinstance(value, str):
        raise ValidationError(f"{what} must be a string")
    cleaned = value.strip()
    if not cleaned:
        raise ValidationError(f"{what} must not be empty")
    if len(cleaned) > 255:
        raise ValidationError(f"{what} is too long")
    if any(ch in cleaned for ch in "\x00\r\n"):
        raise ValidationError(f"{what} contains control characters")
    if not IDENTIFIER_RE.match(cleaned):
        raise ValidationError(f"{what} contains unsupported characters")
    return cleaned


def normalize_command(value: Any, max_len: int = 4096) -> str:
    """Return a cleaned command string, or raise :class:`ValidationError`."""
    if not isinstance(value, str):
        raise ValidationError("cmd must be a string")
    if not value.strip():
        raise ValidationError("cmd must not be empty")
    if "\x00" in value:
        raise ValidationError("cmd must not contain NUL bytes")
    if len(value) > max_len:
        raise ValidationError(f"cmd exceeds {max_len} bytes")
    return value


def is_i2p_host(host: str) -> bool:
    """True for ``foo.i2p`` / ``foo.b32.i2p`` style destinations."""
    lowered = host.lower().rstrip(".")
    return lowered.endswith(I2P_SUFFIXES)


def split_host_port(value: str) -> tuple[str | None, int | None]:
    """Split ``host[:port]`` / ``[v6addr][:port]`` into its parts."""
    if value.startswith("["):
        end = value.find("]")
        if end < 0:
            return None, None
        host = value[1:end]
        rest = value[end + 1 :]
        if not rest:
            return host, 80
        if rest.startswith(":"):
            try:
                return host, int(rest[1:])
            except ValueError:
                return None, None
        return None, None
    if value.count(":") > 1:  # bare IPv6 literal, no port
        try:
            ipaddress.IPv6Address(value)
        except ValueError:
            return None, None
        return value, 80
    host, sep, port_text = value.partition(":")
    if not sep:
        return host, 80
    if not port_text.isdigit():
        return None, None
    port = int(port_text)
    if not 1 <= port <= 65535:
        return None, None
    return host, port


def _ip_is_forbidden(candidate: ipaddress._BaseAddress) -> bool:
    """True when an address must never be contacted by the server."""
    if (
        isinstance(candidate, ipaddress.IPv6Address)
        and candidate.ipv4_mapped is not None
    ):
        candidate = candidate.ipv4_mapped
    if candidate in _METADATA_IPS:
        return True
    return bool(
        candidate.is_loopback
        or candidate.is_private
        or candidate.is_link_local
        or candidate.is_multicast
        or candidate.is_reserved
        or candidate.is_unspecified
        or not candidate.is_global
    )


def host_is_dialable(host: str, allow_private: bool = False) -> bool:
    """True when ``host`` is a host this server may contact.

    I2P destinations short-circuit here: they are resolved inside I2P by the
    router proxy, so there is no local DNS lookup and no metadata-SSRF risk.
    Everything else must parse as an address or resolve to public addresses.
    """
    if is_i2p_host(host):
        return True
    try:
        literal = ipaddress.ip_address(host)
    except ValueError:
        literal = None
    if literal is not None:
        return allow_private or not _ip_is_forbidden(literal)
    try:
        infos = socket.getaddrinfo(host, "http", proto=socket.IPPROTO_TCP)
    except (socket.gaierror, OSError):
        return False
    if not infos:
        return False
    for info in infos:
        try:
            addr = ipaddress.ip_address(info[4][0])
        except ValueError:
            return False
        if not allow_private and _ip_is_forbidden(addr):
            return False
    return True


def build_target_url(
    entry: str,
    path: str,
    *,
    allowed_ports: frozenset[int] = frozenset({80, 8080}),
    allow_private: bool = False,
) -> str | None:
    """Build the URL used to call a bot, or ``None`` when it is not permitted.

    Returns the plain HTTP URL for clearnet hosts. I2P destinations are returned
    as ``http://<name>.i2p<path>`` and the caller must route them through
    ``Settings.i2p_http_proxy``; see ``botcomms.BotClient``.
    """
    cleaned = entry.strip().strip("[]")
    if not cleaned or len(cleaned) > 253:
        return None
    if any(ch in cleaned for ch in " @/"):
        return None
    if "://" in cleaned:
        return None

    host, port = split_host_port(cleaned)
    if not host or port is None:
        return None
    if not HOST_RE.match(host):
        return None

    if is_i2p_host(host):
        # I2P names carry no port: the proxy decides where it connects.
        return f"http://{host.lower()}{path}"

    if port not in allowed_ports:
        return None
    if not host_is_dialable(host, allow_private):
        return None
    return f"http://{host}:{port}{path}"


def validate_addr(value: Any, allowed_ports: frozenset[int]) -> str | None:
    """Format-check a ``host[:port]`` roster address and its port allowlist.

    Whether an address may be *dialled* is decided by :func:`build_target_url`;
    this only keeps junk out of the roster.
    """
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        cleaned = normalize_identifier(value, "addr")
    except ValidationError:
        return None
    host, port = split_host_port(cleaned)
    if not host or port is None:
        return None
    if is_i2p_host(host):
        return cleaned
    if port not in allowed_ports:
        return None
    return cleaned


__all__ = [
    "HOST_RE",
    "IDENTIFIER_RE",
    "ValidationError",
    "build_target_url",
    "host_is_dialable",
    "is_i2p_host",
    "normalize_command",
    "normalize_identifier",
    "split_host_port",
    "validate_addr",
]
