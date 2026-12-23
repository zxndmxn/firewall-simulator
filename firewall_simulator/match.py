"""Decide one packet: the first rule that matches wins, else the default."""

from dataclasses import dataclass

from .rules import contains, protocol_name


@dataclass(frozen=True)
class Decision:
    verdict: str
    rule: object            # the Rule that matched, or None for the default
    skipped: tuple          # (rule, [reasons]) for every earlier rule


def misses(rule, packet):
    """Why the rule does not match. An empty list means it does."""
    reasons = []
    if not contains(rule.protocols, packet.protocol):
        reasons.append(f"protocol is {protocol_name(packet.protocol)}, not {rule.protocol}")
    family = packet.family
    for label, ranges, value, text in (
            ("source", rule.sources, packet.source, rule.source_text),
            ("destination", rule.destinations, packet.destination, rule.destination_text)):
        if not contains(ranges.get(family, ()), value):
            reasons.append(f"{label} not in {text}")
    if rule.port_text:
        if packet.port is None:
            reasons.append(f"packet has no port, rule wants {rule.port_text}")
        elif not contains(rule.ports, packet.port):
            reasons.append(f"port {packet.port} not in {rule.port_text}")
    return reasons


def decide(ruleset, packet):
    skipped = []
    for rule in ruleset.rules:
        reasons = misses(rule, packet)
        if not reasons:
            return Decision(rule.action, rule, tuple(skipped))
        skipped.append((rule, reasons))
    return Decision(ruleset.default, None, tuple(skipped))
