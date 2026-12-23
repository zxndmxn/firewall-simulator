"""Find shadowed and redundant rules, exactly, without trying packets.

A rule covers boxes: one per IP version, each the product of four sets
(source, destination, protocol, port). Taking one box from another leaves at
most four boxes, so "what reaches this rule" can be worked out directly.
"""

from dataclasses import dataclass

from .rules import FAMILIES, merge
from .text import InputError

MAX_PIECES = 20_000
MAX_WORK = 50_000_000


def intersect(a, b):
    out, i, j = [], 0, 0
    while i < len(a) and j < len(b):
        low, high = max(a[i][0], b[j][0]), min(a[i][1], b[j][1])
        if low <= high:
            out.append((low, high))
        if a[i][1] < b[j][1]:
            i += 1
        else:
            j += 1
    return tuple(out)


def subtract(a, b):
    out = []
    for low, high in a:
        for cut_low, cut_high in b:
            if cut_high < low or cut_low > high:
                continue
            if cut_low > low:
                out.append((low, cut_low - 1))
            low = cut_high + 1
            if low > high:
                break
        if low <= high:
            out.append((low, high))
    return tuple(out)


def boxes(rule):
    return {family: [(rule.sources[family], rule.destinations[family],
                      rule.protocols, rule.ports)]
            for family in FAMILIES
            if family in rule.sources and family in rule.destinations}


class Budget:
    def __init__(self):
        self.left = MAX_WORK

    def spend(self, amount):
        self.left -= amount
        if self.left < 0:
            raise InputError("these rules are too tangled to analyse within the limit")


def take(space, other, budget):
    """Remove other from space. Returns (what is left, whether anything went)."""
    left, hit = {}, False
    for family, pieces in space.items():
        cut = other.get(family)
        if not cut:
            left[family] = pieces
            continue
        box = cut[0]
        kept = []
        for piece in pieces:
            budget.spend(1 + sum(len(part) for part in piece))
            common = []
            for mine, theirs in zip(piece, box):
                both = intersect(mine, theirs)
                if not both:
                    break
                common.append(both)
            if len(common) < 4:
                kept.append(piece)
                continue
            hit = True
            for axis in range(4):
                rest = subtract(piece[axis], box[axis])
                if rest:
                    kept.append((*common[:axis], merge(rest), *piece[axis + 1:]))
        if len(kept) > MAX_PIECES:
            raise InputError("these rules are too tangled to analyse within the limit")
        if kept:
            left[family] = kept
    return left, hit


@dataclass(frozen=True)
class Finding:
    kind: str               # "shadowed" or "redundant"
    rule: object
    because: tuple          # the Rules responsible, in order
    default: bool = False   # redundant only: the default is one of the reasons


def analyse(ruleset):
    budget = Budget()
    rules = ruleset.rules
    covered = [boxes(rule) for rule in rules]
    findings = []
    for index, rule in enumerate(rules):
        space, takers = covered[index], []
        for earlier in range(index):
            space, hit = take(space, covered[earlier], budget)
            if hit:
                takers.append(rules[earlier])
            if not space:
                break
        if not space:
            findings.append(Finding("shadowed", rule, tuple(takers)))
            continue
        # What would happen to the packets that reach this rule without it?
        catchers, same = [], True
        for later in range(index + 1, len(rules)):
            space, hit = take(space, covered[later], budget)
            if hit:
                if rules[later].action != rule.action:
                    same = False
                    break
                catchers.append(rules[later])
            if not space:
                break
        default = bool(space)
        if same and default:
            same = ruleset.default == rule.action
        if same:
            findings.append(Finding("redundant", rule, tuple(catchers), default))
    return findings
