import os
import re
import unittest

from .support import ROOT, run

EXAMPLE = re.compile(r"^```\n\$ firewall-simulator (.+)\n((?:.*\n)*?)```$", re.M)


class Readme(unittest.TestCase):
    def test_examples_are_real_output(self):
        found = EXAMPLE.findall((ROOT / "README.md").read_text(encoding="utf-8"))
        self.assertEqual(len(found), 3)
        before = os.getcwd()
        os.chdir(ROOT)
        try:
            for command, shown in found:
                with self.subTest(command=command):
                    self.assertEqual(run(*command.split())[1], shown)
        finally:
            os.chdir(before)
