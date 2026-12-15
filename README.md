# firewall-simulator

Simulate firewall rulesets against packets before you deploy them.

**Language:** Python · **Interface:** CLI only · **Status:** planned

## MVP (v0.1)
- Load ordered rules (allow/deny, src/dst/port/proto), first-match semantics
- Feed test packets, show which rule matched and why
- Detect shadowed and redundant rules

## Rules
- Small, single-purpose, works end to end before it grows.
- Tests for the core logic. No telemetry.
- Use only on systems you own or are authorized to test.
