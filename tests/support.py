import contextlib
import io
import tempfile
from pathlib import Path

from firewall_simulator import cli

ROOT = Path(__file__).resolve().parent.parent
RULES = str(ROOT / "samples" / "rules.toml")
PACKETS = str(ROOT / "samples" / "packets.toml")


class Terminal(io.StringIO):
    def isatty(self):
        return True


def run(*argv, tty=False):
    out, err = (Terminal() if tty else io.StringIO()), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            code = cli.run(list(argv))
        except SystemExit as stop:
            code = stop.code
    return code, out.getvalue(), err.getvalue()


@contextlib.contextmanager
def files(*contents):
    """Write each str or bytes to a file and give back the paths."""
    with tempfile.TemporaryDirectory() as folder:
        paths = []
        for number, content in enumerate(contents):
            path = Path(folder, f"file{number}.toml")
            path.write_bytes(content.encode() if isinstance(content, str) else content)
            paths.append(str(path))
        yield paths


def rule(name="r", action="allow", protocol='"tcp"', source='"any"', destination='"any"', ports=None):
    text = (f'[[rules]]\nname = "{name}"\naction = "{action}"\nprotocol = {protocol}\n'
            f"source = {source}\ndestination = {destination}\n")
    return text + (f"ports = {ports}\n" if ports else "")
