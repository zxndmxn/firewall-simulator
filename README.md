# firewall-simulator

**Fire a pretend packet at your rules and see which one catches it.**

<img src="docs/hero.svg" width="480" alt="A packet stopped by rule 1, so rule 5 is never reached">

Test a rules file before it goes live. It only reads files: no network, nothing from this machine's firewall.

**It models a list of rules, not a firewall.** See [What it cannot model](#what-it-cannot-model).

## Try it

Find the rules that can never fire:

```
$ firewall-simulator lint samples/rules.toml
7 rules in samples/rules.toml, default deny
  SHADOWED   rule 5 'partner-https'
             never reached: rule 1 'block-bad-net' takes all its packets
  SHADOWED   rule 6 'office-web'
             never reached: rule 2 'web' takes all its packets
  REDUNDANT  rule 7 'drop-telnet'
             removing it changes nothing: the default would decide the same
```

Check a file of packets:

```
$ firewall-simulator test samples/rules.toml samples/packets.toml
5 packets against samples/rules.toml
  ok    public https        ALLOW  rule 2 'web'
  ok    https over IPv6     ALLOW  rule 2 'web'
  ok    ssh from admin      ALLOW  rule 3 'admin-ssh'
  ok    ssh from elsewhere  DENY   default
  DIFF  partner https       DENY   rule 1 'block-bad-net'  (expected allow)
1 of 5 differ
```

## Install

Python 3.12+, no third-party packages.

```
git clone https://github.com/zxndmxn/firewall-simulator
cd firewall-simulator
python3 -m firewall_simulator lint samples/rules.toml
```

`pipx install .` adds the `firewall-simulator` command. You can also install the packaged release.

```sh
release=https://github.com/zxndmxn/firewall-simulator/releases/download/v0.1.1
curl -fsSLO "$release/firewall-simulator-0.1.1.tar.gz"
curl -fsSLO "$release/SHA256SUMS"
sha256sum -c SHA256SUMS
pipx install ./firewall-simulator-0.1.1.tar.gz
```

## Use

```
firewall-simulator packet RULES --protocol P --source A --destination B [--port N]
firewall-simulator test   RULES PACKETS
firewall-simulator lint   RULES
```

## What it cannot model

No connection state, no NAT, no vendor features, and no import from iptables or nftables. Test the real firewall too.

<details>
<summary><b>The full list</b></summary>

- **Connection state.** There are no sessions, so reply traffic is not allowed
  automatically. Each packet is judged alone.
- **NAT.** Addresses and ports are matched as written; nothing is translated.
- **Vendor quirks.** Implicit rules, rule groups and chains, jumps, `reject` or
  `log` actions, last-match evaluation and anti-lockout rules are not modelled.
- **Other matches.** Source ports, interfaces, direction, zones, ICMP types, TCP
  flags, time of day, rate limits, names and address groups are not modelled.
- **Routing and address families.** Whether a packet would arrive at the
  firewall at all is not checked. An IPv4-mapped IPv6 address is treated as IPv6.

It does not import iptables, nftables or any vendor's format. A verdict here is
about your TOML file; test the real firewall too.

</details>

<details>
<summary><b>One packet, every rule explained</b></summary>

```
$ firewall-simulator packet samples/rules.toml --protocol tcp --source 198.51.100.99 --destination 192.0.2.20 --port 22
tcp 198.51.100.99 -> 192.0.2.20 port 22
DENY  by the default, no rule matched
    1  block-bad-net  no: source not in 203.0.113.0/24
    2  web            no: destination not in 192.0.2.10, 2001:db8:1::10; port 22 not in 80, 443
    3  admin-ssh      no: source not in 198.51.100.0/28
    4  dns            no: protocol is tcp, not udp; source not in 192.0.2.0/24; destination not in 192.0.2.53; port 22 not in 53
    5  partner-https  no: source not in 203.0.113.7; destination not in 192.0.2.10; port 22 not in 443
    6  office-web     no: destination not in 192.0.2.10; port 22 not in 443
    7  drop-telnet    no: port 22 not in 23
```

</details>

<details>
<summary><b>Packet and rules file format</b></summary>

```toml
[[packets]]
name = "public https"        # optional
protocol = "tcp"
source = "198.51.100.200"    # one address
destination = "192.0.2.10"
port = 443                   # required for tcp, udp, sctp; not allowed otherwise
expect = "allow"             # or "deny"
```

### Rules file

Rules are read top to bottom and the first match wins. If none matches, the
default decides.

```toml
default = "deny"             # required: "allow" or "deny"

[[rules]]
name = "web"                 # required, unique
action = "allow"             # "allow" or "deny"
protocol = "tcp"             # tcp, udp, icmp, icmpv6, sctp, a number 0-255, or "any"
source = "any"               # address, network, "any", or a list of these
destination = ["192.0.2.10", "2001:db8:1::10"]
ports = [80, "8000-8080"]    # destination ports; optional, tcp/udp/sctp only
```

- Every key except `ports` is required. An unknown key is an error, so a typo
  cannot silently widen a rule.
- `"any"` covers both IPv4 and IPv6. A network with host bits set
  (`192.0.2.5/24`) is an error.
- A rule without `ports` matches every port.
- Limits: 1 MiB per file, 1000 rules, 5000 packets, 256 entries per list.
- Control and formatting characters are removed from anything printed from a file.

</details>

<details>
<summary><b>Shadowed and redundant</b></summary>

- **Shadowed**: no packet ever reaches the rule, because earlier rules take all
  of them. The rules that take them are named. They may act the same way or the
  opposite way.
- **Redundant**: packets do reach it, but without it every one would get the
  same verdict. The later rules (or the default) that would decide are named.

Both are worked out over the whole address, protocol and port space, not by
sampling. Each redundant finding holds **on its own**: remove one rule and run
`lint` again, because two rules can each cover for the other.

Very tangled rule sets can exceed the work limit. `lint` then exits 2 and says
so instead of giving a partial answer.

</details>

<details>
<summary><b>Flags and exit codes</b></summary>

Each command takes `--json` and `--no-color`. `NO_COLOR` is honoured, and colour
is only used on a terminal. `firewall-simulator --version` prints the version.

| Command | Exit 0 | Exit 1 | Exit 2 |
|---------|--------|--------|--------|
| `packet` | answered, allow **or** deny | | error |
| `test` | every packet got its expected verdict | at least one differs | error |
| `lint` | nothing found | shadowed or redundant rules | error |

</details>

<details>
<summary><b>Build and test</b></summary>

```
python3 -m unittest
```

One test builds random rule sets on a small address space and checks the shadow
and redundancy finder against trying every packet.

</details>

---

Use it only on systems you own or are authorized to test.

By [zxndmxn](https://github.com/zxndmxn) · [kamas.dev](https://kamas.dev) · [MIT](LICENSE)
