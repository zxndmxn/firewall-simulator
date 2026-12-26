import tempfile
import unittest
from pathlib import Path

from firewall_simulator.rules import load_rules
from firewall_simulator.text import InputError


class DeepKeys(unittest.TestCase):
    def load(self, text):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder, "rules.toml")
            path.write_text(text, encoding="utf-8")
            return load_rules(str(path))

    def test_long_dotted_key_is_refused(self):
        for text in ("a." * 20000 + "a = 1", '"a".' * 200 + "a = 1", "[" + "a." * 200 + "a]"):
            with self.assertRaisesRegex(InputError, "nested too deeply"):
                self.load('default = "deny"\n' + text)

    def test_many_addresses_on_one_line_still_load(self):
        hosts = ", ".join(f'"10.0.{n}.1"' for n in range(200))
        text = ('default = "deny"  # 1.2.3.4\n[[rules]]\nname = "a.b"\naction = "allow"\n'
                f'protocol = "tcp"\nsource = [{hosts}]\ndestination = "any"\n')
        self.assertEqual(len(self.load(text).rules), 1)
