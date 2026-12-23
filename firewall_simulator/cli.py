"""Command line."""

import argparse
import json
import os
import shutil
import sys
import textwrap

from . import __version__
from .analyse import analyse
from .match import decide
from .rules import load_packets, load_rules, make_packet
from .text import InputError, clean

ACCENT = "\x1b[38;5;33m"
GOOD = "\x1b[38;5;84m"
BAD = "\x1b[38;5;197m"
WARN = "\x1b[38;5;208m"
DIM = "\x1b[38;5;245m"
BOLD = "\x1b[1m"
RESET = "\x1b[0m"


def use_color(stream, no_color):
    if no_color or os.environ.get("NO_COLOR") or os.environ.get("TERM") == "dumb":
        return False
    return stream.isatty()


def wrap(text, width, indent):
    """Text as lines behind an indent of that many columns. No width: one line."""
    if not width:
        return [text]
    return textwrap.wrap(text, max(width - indent, 20), break_on_hyphens=False) or [text]


def screen_width():
    return shutil.get_terminal_size().columns if sys.stdout.isatty() else None


class Painter:
    def __init__(self, color):
        self.color = color

    def __call__(self, code, text):
        return code + text + RESET if self.color else text

    def verdict(self, verdict, width=0):
        return self((GOOD if verdict == "allow" else BAD) + BOLD, verdict.upper().ljust(width))


def emit(stream, text):
    """Write text, escaping what the stream's encoding cannot show."""
    if stream is None:
        raise OSError("no output stream")
    encoding = getattr(stream, "encoding", None) or "utf-8"
    stream.write(text.encode(encoding, "backslashreplace").decode(encoding))


def label(rule):
    return f"rule {rule.number} '{rule.name}'"


def reference(rule):
    return None if rule is None else {"number": rule.number, "name": rule.name}


def cmd_packet(args, paint):
    ruleset = load_rules(args.rules)
    packet = make_packet("", args.protocol, args.source, args.destination, args.port, "packet")
    decision = decide(ruleset, packet)
    if args.json:
        return 0, {
            "packet": packet.describe(), "verdict": decision.verdict,
            "rule": reference(decision.rule),
            "skipped": [{**reference(r), "reasons": why} for r, why in decision.skipped],
        }
    by = f"by {label(decision.rule)}" if decision.rule else "by the default, no rule matched"
    lines = [paint(ACCENT, packet.describe()), f"{paint.verdict(decision.verdict)}  {by}"]
    width = max((len(r.name) for r, _ in decision.skipped), default=0)
    for rule, why in decision.skipped:
        head = f"  {rule.number:>3}  {rule.name.ljust(width)}  "
        first, *more = wrap("no: " + "; ".join(why), screen_width(), len(head))
        lines.append(head + paint(DIM, first))
        lines += [" " * len(head) + paint(DIM, line) for line in more]
    return 0, lines


def cmd_test(args, paint):
    ruleset = load_rules(args.rules)
    results = []
    for packet in load_packets(args.packets):
        decision = decide(ruleset, packet)
        results.append((packet, decision, decision.verdict == packet.expect))
    differ = sum(not ok for _, _, ok in results)
    code = 1 if differ else 0
    if args.json:
        return code, {
            "total": len(results), "differ": differ,
            "results": [{"name": p.name, "packet": p.describe(), "expect": p.expect,
                         "verdict": d.verdict, "rule": reference(d.rule), "ok": ok}
                        for p, d, ok in results],
        }
    lines = [paint(ACCENT, f"{len(results)} packets against {clean(args.rules)}")]
    width = max(len(p.name) for p, _, _ in results)
    for packet, decision, ok in results:
        mark = paint(GOOD, "ok  ") if ok else paint(BAD + BOLD, "DIFF")
        by = label(decision.rule) if decision.rule else "default"
        line = f"  {mark}  {packet.name.ljust(width)}  {paint.verdict(decision.verdict, 5)}  {by}"
        if not ok:
            line += f"  (expected {packet.expect})"
        lines.append(line)
    summary = f"{differ} of {len(results)} differ" if differ else f"all {len(results)} match"
    lines.append(paint((BAD if differ else GOOD) + BOLD, summary))
    return code, lines


def explain(finding):
    names = ", ".join(label(r) for r in finding.because)
    if finding.kind == "shadowed":
        return f"never reached: {names} take{'s' if len(finding.because) == 1 else ''} all its packets"
    by = [names] if names else []
    if finding.default:
        by.append("the default")
    return f"removing it changes nothing: {' and '.join(by)} would decide the same"


def cmd_lint(args, paint):
    ruleset = load_rules(args.rules)
    findings = analyse(ruleset)
    code = 1 if findings else 0
    if args.json:
        return code, {
            "rules": len(ruleset.rules),
            "findings": [{"kind": f.kind, "rule": reference(f.rule),
                          "because": [reference(r) for r in f.because],
                          "default": f.default} for f in findings],
        }
    lines = [paint(ACCENT, f"{len(ruleset.rules)} rules in {clean(args.rules)}, default {ruleset.default}")]
    for finding in findings:
        kind = paint((BAD if finding.kind == "shadowed" else WARN) + BOLD, finding.kind.upper().ljust(9))
        lines.append(f"  {kind}  {label(finding.rule)}")
        lines += [" " * 13 + paint(DIM, line) for line in wrap(explain(finding), screen_width(), 13)]
    if not findings:
        lines.append(paint(GOOD, "  no shadowed or redundant rules"))
    return code, lines


class Parser(argparse.ArgumentParser):
    def error(self, message):
        self.print_usage(sys.stderr)
        self.exit(2, f"{self.prog}: error: {clean(message)}\n")

    def _print_message(self, message, file=None):    # argparse would hide write errors
        if message:
            emit(file or sys.stderr, message)


def build_parser():
    common = Parser(add_help=False, allow_abbrev=False)
    common.add_argument("--json", action="store_true", help="print JSON")
    common.add_argument("--no-color", action="store_true", help="never colour the output")

    p = Parser(prog="firewall-simulator", allow_abbrev=False,
               description="Test firewall rules against packets before they go live. "
                           "Reads files only; never touches a network or a real firewall.")
    p.add_argument("--version", action="version", version=f"firewall-simulator {__version__}")
    commands = p.add_subparsers(dest="command", required=True, metavar="COMMAND")

    def add(name, handler, help, epilog):
        sub = commands.add_parser(name, parents=[common], help=help, description=help,
                                  epilog=epilog, allow_abbrev=False)
        sub.set_defaults(handler=handler)
        sub.add_argument("rules", help="TOML rules file")
        return sub

    one = add("packet", cmd_packet, "decide one packet and explain why",
              "Exit codes: 0 answered (allow or deny), 2 error.")
    one.add_argument("--protocol", required=True, type=protocol_argument,
                     help="tcp, udp, icmp, icmpv6, sctp or a number")
    one.add_argument("--source", required=True, help="source address")
    one.add_argument("--destination", required=True, help="destination address")
    one.add_argument("--port", type=port_argument, help="destination port (tcp, udp, sctp)")

    test = add("test", cmd_test, "check a file of packets with expected results",
               "Exit codes: 0 all match, 1 any differ, 2 error.")
    test.add_argument("packets", help="TOML packets file")

    add("lint", cmd_lint, "find shadowed and redundant rules",
        "Exit codes: 0 none found, 1 found some, 2 error.")
    return p


def protocol_argument(text):
    return int(text) if text.isascii() and text.isdigit() and len(text) <= 3 else text


def port_argument(text):
    if not (text.isascii() and text.isdigit() and len(text) <= 5):
        raise argparse.ArgumentTypeError("port must be a number from 0 to 65535")
    return int(text)


def run(argv):
    args = build_parser().parse_args(argv)
    paint = Painter(not args.json and use_color(sys.stdout, args.no_color))
    try:
        code, result = args.handler(args, paint)
    except InputError as error:
        return fail(args, str(error))
    except Exception as error:      # a traceback would exit 1, which means "differs"
        return fail(args, f"internal error: {type(error).__name__}")
    text = json.dumps(result, indent=2) if args.json else "\n".join(result)
    emit(sys.stdout, text + "\n")
    return code


def fail(args, message):
    message = clean(message)
    if args.json:
        emit(sys.stdout, json.dumps({"error": message}) + "\n")
    else:
        emit(sys.stderr, f"error: {message}\n")
    return 2


def main():
    """Any failure, including one while writing the result, exits 2."""
    try:
        try:
            code = run(sys.argv[1:])
        except SystemExit as stop:          # argparse: --help, --version, bad usage
            code = stop.code
        if sys.stdout is None:
            raise OSError("standard output is closed")
        sys.stdout.flush()
    except BaseException as error:
        code = 2
        try:
            if sys.stderr is not None:
                sys.stderr.write(f"error: could not finish ({type(error).__name__})\n")
                sys.stderr.flush()
        except Exception:
            pass
        os._exit(code)          # a normal exit would retry the failed write and complain
    sys.exit(code)
