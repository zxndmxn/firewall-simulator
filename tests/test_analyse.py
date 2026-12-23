import ipaddress
import itertools
import random
import unittest

from firewall_simulator.analyse import analyse, intersect, subtract
from firewall_simulator.match import decide
from firewall_simulator.rules import Packet, Ruleset, read_rule

from .support import files, rule, run

# Every rule below stays inside these blocks, these ports and tcp, udp and icmp.
# So one address, port and protocol outside them stands for all the others, and
# trying every combination here is the same as trying every packet.
BLOCKS = {4: "192.0.2.0/30", 6: "2001:db8::/126"}
OUTSIDE = {4: "198.51.100.1", 6: "2001:db8:ffff::1"}
PORTS = range(6)
OUTSIDE_PORT = 40000
PROTOCOLS = (1, 6, 17)
OUTSIDE_PROTOCOL = 50


def every_packet():
    packets = []
    for family, block in BLOCKS.items():
        hosts = [int(a) for a in ipaddress.ip_network(block)]
        hosts.append(int(ipaddress.ip_address(OUTSIDE[family])))
        for protocol in (*PROTOCOLS, OUTSIDE_PROTOCOL):
            ports = [*PORTS, OUTSIDE_PORT] if protocol in (6, 17) else [None]
            packets += [Packet("", protocol, family, s, d, port)
                        for s, d, port in itertools.product(hosts, hosts, ports)]
    return packets


def random_addresses(rng, family):
    if rng.random() < 0.25:
        return "any"
    network = ipaddress.ip_network(BLOCKS[family])
    found = []
    for _ in range(rng.choice((1, 1, 2))):
        prefix = network.prefixlen + rng.randint(0, 2)
        subnet = rng.choice(list(network.subnets(new_prefix=prefix)))
        found.append(str(subnet))
    return found


def random_rule(rng, number):
    family = rng.choice((4, 6))
    table = {"name": f"r{number}", "action": rng.choice(("allow", "deny")),
             "protocol": rng.choice(("any", "tcp", "tcp", "udp", "icmp")),
             "source": random_addresses(rng, family),
             "destination": random_addresses(rng, family)}
    if table["protocol"] in ("tcp", "udp") and rng.random() < 0.6:
        low = rng.choice(PORTS)
        table["ports"] = [f"{low}-{rng.randint(low, PORTS[-1])}"]
    return read_rule(table, number, "random")


class RandomAgainstBruteForce(unittest.TestCase):
    def test_shadowed_and_redundant_match_trying_every_packet(self):
        rng = random.Random(4096)
        packets = every_packet()
        seen = {"shadowed": 0, "redundant": 0, "needed": 0}
        for trial in range(250):
            rules = tuple(random_rule(rng, n) for n in range(1, rng.randint(2, 8)))
            ruleset = Ruleset(rng.choice(("allow", "deny")), rules)
            before = [decide(ruleset, p) for p in packets]
            reached = {d.rule.number for d in before if d.rule}
            shadowed = {r.number for r in rules if r.number not in reached}
            redundant = set()
            for gone in rules:
                if gone.number in shadowed:
                    continue
                rest = Ruleset(ruleset.default, tuple(r for r in rules if r is not gone))
                if all(d.verdict == decide(rest, p).verdict for p, d in zip(packets, before)):
                    redundant.add(gone.number)
            findings = analyse(ruleset)
            with self.subTest(trial=trial):
                self.assertEqual({f.rule.number for f in findings if f.kind == "shadowed"}, shadowed)
                self.assertEqual({f.rule.number for f in findings if f.kind == "redundant"}, redundant)
                for finding in findings:
                    self.check_blame(ruleset, finding, packets, before)
            seen["shadowed"] += len(shadowed)
            seen["redundant"] += len(redundant)
            seen["needed"] += len(rules) - len(shadowed) - len(redundant)
        self.assertTrue(all(count > 50 for count in seen.values()), seen)

    def check_blame(self, ruleset, finding, packets, before):
        """The rules named are exactly the ones that get the packets."""
        target = finding.rule
        alone = Ruleset("deny", (target,))
        mine = [(p, d) for p, d in zip(packets, before) if decide(alone, p).rule]
        if finding.kind == "shadowed":
            got = {d.rule.number for _, d in mine}
        else:
            rest = Ruleset(ruleset.default, tuple(r for r in ruleset.rules if r is not target))
            after = [decide(rest, p) for p, d in mine if d.rule is target]
            got = {d.rule.number for d in after if d.rule}
            self.assertEqual(finding.default, any(d.rule is None for d in after))
        self.assertEqual({r.number for r in finding.because}, got)


class Ranges(unittest.TestCase):
    def test_subtract_and_intersect(self):
        self.assertEqual(subtract(((0, 10),), ((3, 4), (8, 20))), ((0, 2), (5, 7)))
        self.assertEqual(subtract(((0, 1), (5, 6)), ((0, 9),)), ())
        self.assertEqual(intersect(((0, 4), (8, 9)), ((3, 8),)), ((3, 4), (8, 8)))


class FullSizeSpace(unittest.TestCase):
    def lint(self, *rules):
        with files('default = "deny"\n' + "".join(rules)) as (path,):
            return run("lint", path)

    def test_two_halves_of_the_internet_shadow_the_whole(self):
        code, out, _ = self.lint(
            rule("low", source='"::/1"'), rule("high", source='"8000::/1"'),
            rule("v6-all", action="deny", source='"::/0"'))
        self.assertEqual(code, 1)
        self.assertIn("rule 1 'low', rule 2 'high' take all its packets", out)

    def test_clean_rules_exit_zero(self):
        code, out, _ = self.lint(rule("a", ports="[80]"), rule("b", ports="[443]"))
        self.assertEqual((code, "no shadowed" in out), (0, True))

    def test_too_tangled_is_an_error_not_a_guess(self):
        from firewall_simulator import analyse as module
        saved, module.MAX_WORK = module.MAX_WORK, 3
        try:
            code, _, err = self.lint(rule("a"), rule("b"))
        finally:
            module.MAX_WORK = saved
        self.assertEqual(code, 2)
        self.assertIn("too tangled", err)
