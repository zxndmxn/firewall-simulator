import json
import os
import subprocess
import sys
import unittest
from unittest import mock

from firewall_simulator import __version__

from .support import PACKETS, ROOT, RULES, files, rule, run

HEAD = 'default = "deny"\n'


def packet(source="198.51.100.5", destination="192.0.2.10", port="443", protocol="tcp"):
    argv = ["--protocol", protocol, "--source", source, "--destination", destination]
    return argv + ([] if port is None else ["--port", port])


class OnePacket(unittest.TestCase):
    def test_verdict_rule_and_reasons(self):
        code, out, _ = run("packet", RULES, *packet(), "--json")
        result = json.loads(out)
        self.assertEqual((code, result["verdict"], result["rule"]["name"]), (0, "allow", "web"))
        self.assertEqual(result["skipped"][0]["reasons"], ["source not in 203.0.113.0/24"])

    def test_default_and_ipv6(self):
        _, out, _ = run("packet", RULES, *packet("2001:db8:2::1", "2001:db8:9::9"), "--json")
        self.assertEqual((json.loads(out)["verdict"], json.loads(out)["rule"]), ("deny", None))

    def test_bad_packets_exit_two(self):
        for argv in (packet(port=None), packet(protocol="icmp"), packet(port="70000"),
                     packet(port="-1"), packet(source="2001:db8::1"), packet(source="nope"),
                     packet(source="fe80::1%eth0"), packet(protocol="gre")):
            with self.subTest(argv=argv):
                code, out, err = run("packet", RULES, *argv)
                self.assertEqual((code, out), (2, ""))
                self.assertIn("error", err)


class PacketFile(unittest.TestCase):
    def test_sample_has_one_difference(self):
        code, out, _ = run("test", RULES, PACKETS, "--json")
        result = json.loads(out)
        self.assertEqual((code, result["total"], result["differ"]), (1, 5, 1))

    def test_all_match_exits_zero(self):
        good = ('[[packets]]\nprotocol = "icmp"\nsource = "192.0.2.1"\n'
                'destination = "192.0.2.2"\nexpect = "deny"\n')
        with files(good) as (path,):
            self.assertEqual(run("test", RULES, path)[0], 0)

    def test_errors_exit_two(self):
        base = '[[packets]]\nprotocol = "tcp"\nsource = "192.0.2.1"\ndestination = "192.0.2.2"\n'
        for bad in ("", "packets = []", base, base + 'expect = "allow"\n',
                    base + 'port = true\nexpect = "allow"\n',
                    base + 'port = 1\nexpect = "maybe"\n',
                    base + 'port = 1\nexpect = "allow"\nsport = 2\n'):
            with self.subTest(bad=bad), files(bad) as (path,):
                self.assertEqual(run("test", RULES, path)[0], 2)
        self.assertEqual(run("test", RULES, "/nonexistent")[0], 2)


class BadRules(unittest.TestCase):
    def test_every_mistake_exits_two(self):
        cases = {
            "no default": rule(),
            "bad default": 'default = "drop"\n',
            "misspelt key": HEAD + rule() + "port = [22]\n",
            "missing source": HEAD + '[[rules]]\nname="a"\naction="allow"\nprotocol="any"\ndestination="any"\n',
            "bad action": HEAD + rule(action="accept"),
            "host bits": HEAD + rule(source='"192.0.2.5/24"'),
            "number as address": HEAD + rule(source="5"),
            "empty list": HEAD + rule(source="[]"),
            "mixed versions": HEAD + rule(source='"192.0.2.0/24"', destination='"2001:db8::/32"'),
            "ports with any": HEAD + rule(protocol='"any"', ports="[1]"),
            "ports with icmp": HEAD + rule(protocol='"icmp"', ports="[1]"),
            "port too big": HEAD + rule(ports="[65536]"),
            "backwards range": HEAD + rule(ports='["9-1"]'),
            "huge digits": HEAD + rule(ports=f'["1-{"9" * 5000}"]'),
            "superscript": HEAD + rule(ports='["\u00b2-3"]'),
            "bool port": HEAD + rule(ports="[true]"),
            "same name": HEAD + rule("a") + rule("a"),
            "rules not a list": HEAD + "rules = 5\n",
            "not toml": "default = ",
            "deep nesting": "x = " + "[" * 100000,
            "binary": b"\xff\xfe\x00",
            "too large": b"#" * (1024 * 1024 + 1),
        }
        for label, content in cases.items():
            with self.subTest(label), files(content) as (path,):
                code, out, err = run("lint", path)
                self.assertEqual((code, out), (2, ""), err)
                self.assertNotIn("internal error", err)

    def test_byte_order_mark_is_accepted(self):
        with files(b"\xef\xbb\xbf" + HEAD.encode()) as (path,):
            self.assertEqual(run("lint", path)[0], 0)

    def test_json_error(self):
        code, out, _ = run("lint", "/nonexistent", "--json")
        self.assertEqual(code, 2)
        self.assertIn("error", json.loads(out))


class Cleaning(unittest.TestCase):
    NASTY = r"a\u001b[31mb\u202ec\nd\u009b"

    def assert_clean(self, text):
        self.assertFalse([c for c in text if c != "\n" and not c.isprintable()], repr(text))

    def test_names_from_files(self):
        with files(HEAD + rule(self.NASTY) + rule("second")) as (path,):
            for argv in (["lint", path], ["packet", path, *packet()]):
                for extra in ([], ["--json"]):
                    with self.subTest(argv=argv[0], extra=extra):
                        _, out, _ = run(*argv, *extra)
                        self.assert_clean(out)
                        self.assertIn("a[31mbcd", out)
                        self.assertNotIn("\\u001b", out)

    def test_hostile_keys_values_and_arguments(self):
        for content in (HEAD + f'"{self.NASTY}" = 1\n', HEAD + rule(source=f'"{self.NASTY}"')):
            with files(content) as (path,):
                self.assert_clean(run("lint", path)[2])
        self.assert_clean(run("lint", "\x1b]0;x\x07")[2])
        self.assert_clean(run("lint", RULES, "\x1b[2J")[2])


class Colour(unittest.TestCase):
    def test_colour_only_on_a_terminal_and_never_when_refused(self):
        with mock.patch.dict(os.environ, {"TERM": "xterm"}):
            os.environ.pop("NO_COLOR", None)
            self.assertIn("\x1b[38;5;33m", run("lint", RULES, tty=True)[1])
            self.assertNotIn("\x1b", run("lint", RULES)[1])
            self.assertNotIn("\x1b", run("lint", RULES, "--no-color", tty=True)[1])
            self.assertNotIn("\x1b", run("lint", RULES, "--json", tty=True)[1])
            os.environ["NO_COLOR"] = "1"
            self.assertNotIn("\x1b", run("lint", RULES, tty=True)[1])


class Wrapping(unittest.TestCase):
    def test_long_reasons_fit_a_terminal(self):
        with mock.patch.dict(os.environ, {"COLUMNS": "60", "NO_COLOR": "1"}):
            out = run("packet", RULES, *packet(destination="192.0.2.20", port="22"), tty=True)[1]
        self.assertLessEqual(max(map(len, out.splitlines())), 60)


class Process(unittest.TestCase):
    def call(self, *argv, **options):
        return subprocess.run([sys.executable, "-B", "-m", "firewall_simulator", *argv],
                              cwd=ROOT, capture_output=True, **options)

    def test_version(self):
        done = self.call("--version")
        self.assertEqual((done.returncode, done.stdout.decode().strip()),
                         (0, f"firewall-simulator {__version__}"))
        self.assertIn(f'version = "{__version__}"', (ROOT / "pyproject.toml").read_text())

    def test_output_that_cannot_be_written_exits_two(self):
        with open("/dev/full", "wb") as full:
            done = subprocess.run([sys.executable, "-B", "-m", "firewall_simulator", "lint", RULES],
                                  cwd=ROOT, stdout=full, stderr=subprocess.PIPE)
        self.assertEqual(done.returncode, 2)

    def test_no_network_or_other_programs(self):
        script = (
            "import sys\n"
            "def hook(event, args):\n"
            "    if event.startswith(('socket.', 'subprocess.', 'os.system', 'os.exec', 'os.spawn')):\n"
            "        raise SystemExit(99)\n"
            "    if event == 'open' and isinstance(args[1], str) and set('wax+') & set(args[1]):\n"
            "        raise SystemExit(98)\n"
            "sys.addaudithook(hook)\n"
            "from firewall_simulator import cli\n"
            f"for argv in (['lint', {RULES!r}], ['test', {RULES!r}, {PACKETS!r}]):\n"
            "    assert cli.run(argv) == 1\n"
            "assert 'socket' not in sys.modules\n")
        done = subprocess.run([sys.executable, "-B", "-c", script], cwd=ROOT, capture_output=True)
        self.assertEqual(done.returncode, 0, done.stderr)
