"""Read rules and packets from TOML.

A set of values is a sorted tuple of (low, high) integer ranges that do not
touch. Addresses, protocols and ports are all stored that way.
"""

import ipaddress
import re
import tomllib
from dataclasses import dataclass

from .text import InputError, clean

MAX_BYTES = 1024 * 1024
MAX_RULES = 1000
MAX_PACKETS = 5000
MAX_LIST = 256
MAX_NAME = 100
# tomllib's time and memory grow with the square of a dotted key's length, so a
# small file could take gigabytes. No rules file needs deep keys.
MAX_DOTS = 100
_PUNCTUATION = re.compile(r"""["'#.,=\n]""")
_STRING_END = {
    '"': re.compile(r'\\[^\n]|"|\n'),
    "'": re.compile(r"'|\n"),
    '"""': re.compile(r'\\[\s\S]|"{3,5}'),
    "'''": re.compile(r"'{3,5}"),
}


def has_deep_key(text):
    """Count dots outside strings and comments before handing TOML to tomllib."""
    pos = dots = 0
    while token := _PUNCTUATION.search(text, pos):
        char = token[0]
        pos = token.end()
        if char in ('"', "'"):
            delim = char * 3 if text.startswith(char * 3, token.start()) else char
            pos = token.start() + len(delim)
            for end in _STRING_END[delim].finditer(text, pos):
                if not end[0].startswith("\\"):
                    pos = end.end()
                    break
            else:
                # An unterminated string is reported by tomllib.
                return False
        elif char == "#":
            newline = text.find("\n", pos)
            pos = len(text) if newline < 0 else newline
        elif char == ".":
            dots += 1
            if dots > MAX_DOTS:
                return True
        else:
            dots = 0
    return False

ACTIONS = ("allow", "deny")
FAMILIES = (4, 6)
PROTOCOLS = {"icmp": 1, "tcp": 6, "udp": 17, "icmpv6": 58, "sctp": 132}
PROTOCOL_NAMES = {number: name for name, number in PROTOCOLS.items()}
PORT_PROTOCOLS = {6, 17, 132}
ALL_PROTOCOLS = ((0, 255),)
ALL_PORTS = ((0, 65535),)
ALL_ADDRESSES = {4: ((0, 2 ** 32 - 1),), 6: ((0, 2 ** 128 - 1),)}


def merge(ranges):
    merged = []
    for low, high in sorted(ranges):
        if merged and low <= merged[-1][1] + 1:
            if high > merged[-1][1]:
                merged[-1] = (merged[-1][0], high)
        else:
            merged.append((low, high))
    return tuple(merged)


def contains(ranges, value):
    return any(low <= value <= high for low, high in ranges)


@dataclass(frozen=True)
class Rule:
    number: int
    name: str
    action: str
    protocol: str
    protocols: tuple
    sources: dict          # family -> ranges; a missing family matches nothing
    destinations: dict
    source_text: str
    destination_text: str
    ports: tuple
    port_text: str         # empty when the rule does not name ports


@dataclass(frozen=True)
class Ruleset:
    default: str
    rules: tuple


@dataclass(frozen=True)
class Packet:
    name: str
    protocol: int
    family: int
    source: int
    destination: int
    port: int | None
    expect: str | None = None

    def describe(self):
        make = ipaddress.IPv4Address if self.family == 4 else ipaddress.IPv6Address
        port = "" if self.port is None else f" port {self.port}"
        return (f"{protocol_name(self.protocol)} {make(self.source)} -> "
                f"{make(self.destination)}{port}")


def protocol_name(number):
    return PROTOCOL_NAMES.get(number, f"protocol {number}")


def read_toml(path):
    try:
        with open(path, "rb") as handle:
            data = handle.read(MAX_BYTES + 1)
    except (OSError, ValueError) as error:
        why = getattr(error, "strerror", None) or "cannot be read"
        raise InputError(f"{path}: {why}") from None
    if len(data) > MAX_BYTES:
        raise InputError(f"{path}: larger than {MAX_BYTES} bytes")
    try:
        text = data.decode("utf-8-sig")
        if has_deep_key(text):
            raise InputError(f"{path}: a key is nested too deeply")
        return tomllib.loads(text)
    except UnicodeDecodeError:
        raise InputError(f"{path}: not UTF-8 text") from None
    except (tomllib.TOMLDecodeError, ValueError, RecursionError) as error:
        raise InputError(f"{path}: not valid TOML ({clean(error, 200)})") from None


def check_keys(table, where, required, optional=()):
    if not isinstance(table, dict):
        raise InputError(f"{where}: must be a table")
    unknown = sorted(set(table) - set(required) - set(optional))
    if unknown:         # a misspelt key must not silently widen a rule
        raise InputError(f"{where}: unknown key '{clean(unknown[0], 40)}'")
    missing = [key for key in required if key not in table]
    if missing:
        raise InputError(f"{where}: missing '{missing[0]}'")


def read_name(value, where):
    if not isinstance(value, str) or not clean(value).strip():
        raise InputError(f"{where}: name must be a non-empty string")
    return clean(value, MAX_NAME).strip()


def read_action(value, where):
    if value not in ACTIONS:
        raise InputError(f"{where} must be \"allow\" or \"deny\"")
    return value


def read_number(value, low, high):
    if type(value) is int and low <= value <= high:
        return value
    return None


def read_protocol(value, where):
    if isinstance(value, str) and value in PROTOCOLS:
        return PROTOCOLS[value]
    number = read_number(value, 0, 255)
    if number is None:
        names = ", ".join(PROTOCOLS)
        raise InputError(f"{where}: protocol must be one of {names}, or a number 0-255")
    return number


def read_list(value, where):
    items = value if isinstance(value, list) else [value]
    if not items or len(items) > MAX_LIST:
        raise InputError(f"{where}: needs 1 to {MAX_LIST} entries")
    return items


def read_addresses(value, where):
    """Return ({family: ranges}, text shown to the user)."""
    found = {4: [], 6: []}
    shown = []
    for item in read_list(value, where):
        if item == "any":
            for family in FAMILIES:
                found[family] += ALL_ADDRESSES[family]
            shown.append("any")
            continue
        if not isinstance(item, str) or "%" in item:
            raise InputError(f"{where}: '{clean(item, 60)}' is not an address or network")
        try:
            network = ipaddress.ip_network(item)
        except ValueError as error:
            raise InputError(f"{where}: {clean(error, 120)}") from None
        found[network.version].append(
            (int(network.network_address), int(network.broadcast_address)))
        host = network.prefixlen == network.max_prefixlen
        shown.append(str(network.network_address if host else network))
    return {f: merge(r) for f, r in found.items() if r}, ", ".join(shown)


def read_ports(value, where):
    ranges, shown = [], []
    for item in read_list(value, where):
        low = high = read_number(item, 0, 65535)
        if isinstance(item, str):
            first, dash, last = item.partition("-")
            if dash and all(p.isascii() and p.isdigit() and len(p) <= 5 for p in (first, last)):
                low, high = int(first), int(last)
        if low is None or not 0 <= low <= high <= 65535:
            raise InputError(f"{where}: '{clean(item, 40)}' is not a port or a range like \"8000-8080\"")
        ranges.append((low, high))
        shown.append(str(low) if low == high else f"{low}-{high}")
    return merge(ranges), ", ".join(shown)


def read_rule(table, number, where):
    check_keys(table, where, ("name", "action", "protocol", "source", "destination"), ("ports",))
    name = read_name(table["name"], where)
    where = f"{where} '{name}'"
    action = read_action(table["action"], f"{where}: action")
    if table["protocol"] == "any":
        protocol, protocols = "any", ALL_PROTOCOLS
    else:
        value = read_protocol(table["protocol"], where)
        protocol, protocols = protocol_name(value), ((value, value),)
    sources, source_text = read_addresses(table["source"], f"{where}: source")
    destinations, destination_text = read_addresses(table["destination"], f"{where}: destination")
    if not set(sources) & set(destinations):
        raise InputError(f"{where}: source and destination are different IP versions, "
                         "so it can never match")
    ports, port_text = ALL_PORTS, ""
    if "ports" in table:
        if protocol == "any" or protocols[0][0] not in PORT_PROTOCOLS:
            raise InputError(f"{where}: ports need protocol tcp, udp or sctp")
        ports, port_text = read_ports(table["ports"], f"{where}: ports")
    return Rule(number, name, action, protocol, protocols, sources, destinations,
                source_text, destination_text, ports, port_text)


def load_rules(path):
    data = read_toml(path)
    check_keys(data, f"{path}", ("default",), ("rules",))
    default = read_action(data["default"], f"{path}: default")
    tables = data.get("rules", [])
    if not isinstance(tables, list) or len(tables) > MAX_RULES:
        raise InputError(f"{path}: rules must be a list of at most {MAX_RULES} [[rules]] tables")
    rules, names = [], set()
    for number, table in enumerate(tables, 1):
        rule = read_rule(table, number, f"{path}: rule {number}")
        if rule.name in names:
            raise InputError(f"{path}: two rules are named '{rule.name}'")
        names.add(rule.name)
        rules.append(rule)
    return Ruleset(default, tuple(rules))


def make_packet(name, protocol, source, destination, port, where, expect=None):
    number = read_protocol(protocol, where)
    ends = []
    for label, value in (("source", source), ("destination", destination)):
        if not isinstance(value, str) or "%" in value:
            raise InputError(f"{where}: {label} must be one IP address")
        try:
            ends.append(ipaddress.ip_address(value))
        except ValueError:
            raise InputError(f"{where}: {label} '{clean(value, 60)}' is not an IP address") from None
    if ends[0].version != ends[1].version:
        raise InputError(f"{where}: source and destination are different IP versions")
    if number in PORT_PROTOCOLS:
        if read_number(port, 0, 65535) is None:
            raise InputError(f"{where}: {protocol_name(number)} needs a port from 0 to 65535")
    elif port is not None:
        raise InputError(f"{where}: {protocol_name(number)} has no ports")
    return Packet(name, number, ends[0].version, int(ends[0]), int(ends[1]), port, expect)


def load_packets(path):
    data = read_toml(path)
    check_keys(data, f"{path}", ("packets",))
    tables = data["packets"]
    if not isinstance(tables, list) or not 0 < len(tables) <= MAX_PACKETS:
        raise InputError(f"{path}: needs 1 to {MAX_PACKETS} [[packets]] tables")
    packets = []
    for number, table in enumerate(tables, 1):
        where = f"{path}: packet {number}"
        check_keys(table, where, ("protocol", "source", "destination", "expect"), ("name", "port"))
        name = read_name(table["name"], where) if "name" in table else f"packet {number}"
        expect = read_action(table["expect"], f"{where}: expect")
        packets.append(make_packet(name, table["protocol"], table["source"],
                                   table["destination"], table.get("port"), where, expect))
    return tuple(packets)
