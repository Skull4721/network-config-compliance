# network-config-compliance

Audit Cisco IOS / IOS XE router and switch configs against a security baseline, score every device and the whole fleet, and catch configuration drift between versions or against a golden template.

[![CI](https://github.com/Skull4721/network-config-compliance/actions/workflows/ci.yml/badge.svg)](https://github.com/Skull4721/network-config-compliance/actions/workflows/ci.yml)

![Fleet overview of the HTML report](docs/report-overview.png)

## The problem

Network teams are regularly asked to prove that every router and switch meets a hardening baseline: no Telnet, no default SNMP communities, logging to a central server, unused ports shut, and so on. Doing that by reading `show running-config` output by hand does not scale past a handful of devices, and it does not catch the slow drift that happens when people make one-off changes at 2 a.m.

`ncc` reads saved running-configs (or pulls them over SSH), checks them against rules written in YAML, and produces:

- a compliance score per device and for the fleet, weighted by severity
- an HTML report with each finding, the line it came from, and the exact commands to fix it
- JSON and CSV output for dashboards, tickets or spreadsheets
- stable exit codes so it can gate a CI pipeline or a change window
- a section-aware diff between two versions of a config, and a check against a golden template

## Features

- **Own IOS parser** with tests: indentation hierarchy, `!` separators, multi-line banners with any delimiter (`^C`, `#`, `%`, the real ETX byte), `interface range` expansion, nested `router bgp` / `address-family` blocks, `show run` preamble lines.
- **27 rules** in [`baseline.yaml`](src/netcompliance/rules/baseline.yaml) covering management plane, authentication, SNMP, logging/NTP, layer 2 access ports and internet edge interfaces. Rules reference the matching CIS Cisco IOS benchmark item where one exists.
- **Scoped rules**: each rule can target routers or switches, specific interface roles (from description tags such as `[user]`, `[edge]`, `[unused]`), port modes (access/trunk/routed), or only run when a feature is configured.
- **Waivers in the config itself**: `! ncc-waive: NCC-SNMP-003 Legacy NMS, CHG-1042` records an accepted exception next to the config it applies to. Waived rules are shown in the report but not scored.
- **Remediation you can paste**: findings inside an interface or line block are wrapped in the right context (`interface Gi1/0/5` / ` shutdown` / ` exit`), and each device gets a combined fix script.
- **Secrets stay out of reports**: password hashes, keys and SNMP communities are replaced with `<redacted>` in findings and drift output (`--show-secrets` turns this off for drift).
- **Drift detection** that understands IOS: reordered `ntp server` lines are not drift, interface blocks are compared as units, ACLs are compared in order because order changes behaviour.
- **Golden templates** in Jinja2 with per-device variable files, in "required lines" mode or `--strict` mode.
- **Optional `fetch`** command that pulls configs with netmiko. It is an optional extra and is mocked in tests; nothing else needs network access.

## Quick start (about 2 minutes)

Requires Python 3.12 or newer.

**macOS / Linux**

```bash
git clone https://github.com/Skull4721/network-config-compliance.git
cd network-config-compliance
python3 -m venv .venv
source .venv/bin/activate
pip install -e .
ncc audit samples/configs --html reports/compliance.html
```

**Windows (PowerShell)**

```powershell
git clone https://github.com/Skull4721/network-config-compliance.git
cd network-config-compliance
py -3.12 -m venv .venv
.venv\Scripts\Activate.ps1
pip install -e .
ncc audit samples/configs --html reports/compliance.html
```

Then open `reports/compliance.html` in a browser. If `ncc` is not on your PATH, `python -m netcompliance` works the same way.

The sample fleet has eight devices with planted problems, so this run ends with exit code 1:

```text
DEVICE         TYPE      SCORE  CRIT HIGH  MED  LOW
---------------------------------------------------
access-sw-01   switch    19.6%     1    9    7    2
access-sw-02   switch    83.5%     0    2    2    0
branch-rtr-01  router     1.1%     2    9    8    1
branch-sw-01   switch    59.4%     0    4    6    1
core-rtr-01    router    96.2%     0    0    1    0
dc-sw-01       switch    98.9%     0    0    0    1
dist-sw-01     switch    93.8%     0    0    1    2
edge-rtr-01    router    83.0%     0    2    2    0
---------------------------------------------------
FLEET          8 dev     66.1%     3   26   27    7
FAIL: fleet score 66.1% (fail-on=high, min-score=0)
```

Try the rest of the demo:

```bash
# The remediated version of access-sw-01 passes every rule
ncc audit samples/fixed --fail-on low --min-score 100

# What changed between the original and the remediated config
ncc drift samples/configs/access-sw-01.cfg samples/fixed/access-sw-01.cfg --html reports/drift.html

# Check both versions against the access-switch golden template
ncc golden samples/golden/access-switch.j2 samples/configs/access-sw-01.cfg --vars samples/golden/vars/access-sw-01.yaml
ncc golden samples/golden/access-switch.j2 samples/fixed/access-sw-01.cfg --vars samples/golden/vars/access-sw-01.yaml

# List the rules, or print them as a Markdown table
ncc rules
ncc rules --format markdown
```

### Sample data

| File | Device | Planted problems (examples) |
|---|---|---|
| `core-rtr-01.cfg` | Core router, OSPF + BGP | VTY timeout of 30 min; SNMPv2c waived in-config |
| `access-sw-01.cfg` | 48-port access switch | Telnet, `enable password`, type 7 user password, SNMP `public`, ports in VLAN 1, unused ports up, no BPDU guard |
| `access-sw-02.cfg` | Access switch | RW SNMP community, console timeout disabled, one user port without port-security |
| `branch-rtr-01.cfg` | Branch router with NAT | No enable secret, clear-text user, `public`/`private` RW, `transport input all`, unfiltered ISP interface |
| `branch-sw-01.cfg` | Small branch switch | No AAA, no access-class, spare port up, no BPDU guard |
| `dist-sw-01.cfg` | L3 distribution switch | Trunk with native VLAN 1, uptime log timestamps, one VTY range without ACL |
| `dc-sw-01.cfg` | Server access switch | Missing login banner only |
| `edge-rtr-01.cfg` | Internet edge with zone-based firewall | HTTP server on, CDP on ISP links, backup ISP link outside any zone, SNMPv3 without `priv`; banner text that looks like config |
| `fixed/access-sw-01.cfg` | Remediated access-sw-01 | Passes all rules and the golden template |

All addresses are private or documentation ranges, and all hashes are made up.

## Screenshots

| Findings with remediation | Section-aware drift |
|---|---|
| ![Device findings](docs/report-device-findings.png) | ![Drift report](docs/drift-report.png) |

## Rules

Generated with `ncc rules --format markdown`. Values in `<ANGLE-BRACKETS>` are placeholders you fill in.

| Rule | Severity | Applies to | Why it matters | Fix |
|---|---|---|---|---|
| **NCC-MGMT-001** VTY lines accept SSH only | high | all | Telnet sends usernames, passwords and every command in clear text. Remote management lines must allow SSH and nothing else. If no "transport input" line is present, older images default to allowing Telnet. | `transport input ssh` |
| **NCC-MGMT-002** SSH version 2 is enforced | high | all | SSH version 1 has known cryptographic weaknesses. Pinning version 2 stops clients from negotiating down. | `ip ssh version 2` |
| **NCC-MGMT-003** VTY lines have an access-class | medium | all | An access-class limits which source addresses can open a management session, so a leaked password alone is not enough to log in from anywhere. | `access-class MGMT-ACCESS in` |
| **NCC-MGMT-004** Console idle timeout is 10 minutes or less | medium | all | An unattended console session left logged in gives anyone with physical access full control. "exec-timeout 0 0" disables the timeout entirely. | `exec-timeout 10 0` |
| **NCC-MGMT-005** VTY idle timeout is 10 minutes or less | medium | all | Idle remote sessions tie up VTY lines and can be hijacked from an unlocked workstation. Set an explicit timeout of 10 minutes or less. | `exec-timeout 10 0` |
| **NCC-MGMT-006** Plain HTTP management server is disabled | high | all | The HTTP server exposes the web UI and REST endpoints without encryption. Use "ip http secure-server" if web management is needed at all. | `no ip http server` |
| **NCC-MGMT-007** A login or MOTD banner is configured | low | all | A warning banner states that access is restricted and monitored. Many organisations need it before unauthorised access can be acted on. | `banner login ^C Authorized access only. Activity is logged. ^C` |
| **NCC-AUTH-001** Enable secret is set | critical | all | Privileged EXEC mode must be protected by a hashed "enable secret". Without it, anyone at user EXEC can become an administrator. | `enable algorithm-type scrypt secret <NEW-ENABLE-SECRET>` |
| **NCC-AUTH-002** Legacy enable password is removed | high | all | "enable password" is stored in clear text or reversible type 7. It is ignored when an enable secret exists but still leaks a password that is often reused elsewhere. | `no enable password` |
| **NCC-AUTH-003** Service password-encryption is enabled | medium | all | Hides clear-text line and legacy passwords in show output and backups. Type 7 is reversible, so this is a shoulder-surfing control, not real protection; NCC-AUTH-004 covers the real fix. | `service password-encryption` |
| **NCC-AUTH-004** Local users use a hashed secret, not a password | high | all | "username X password" stores type 0 (clear) or type 7 (trivially reversible) credentials. "username X secret" stores a one-way hash (type 8 or 9 on current images). | `username <USER> privilege <LEVEL> algorithm-type scrypt secret <NEW-SECRET>` |
| **NCC-AUTH-005** AAA new-model is enabled | high | all | AAA new-model enables method lists, so logins can be authenticated against TACACS+ or RADIUS with a local fallback and accounted per user. | `aaa new-model`<br>`aaa authentication login default group tacacs+ local` |
| **NCC-SNMP-001** No default SNMP community strings | critical | all | "public" and "private" are the first strings every scanner tries. A device answering to them leaks its full configuration state, or accepts changes if the community is RW. | `no snmp-server community public`<br>`no snmp-server community private` |
| **NCC-SNMP-002** No read-write SNMP communities | high | all | An RW community lets anyone who learns the string change the running config or copy it to a TFTP server. Make changes through SSH instead. | `no snmp-server community <COMMUNITY> RW` |
| **NCC-SNMP-003** SNMPv1/v2c communities are replaced by SNMPv3 | medium | all | SNMPv1 and v2c send the community string in clear text with every poll. SNMPv3 adds per-user authentication and encryption. | `snmp-server group NMS-RO v3 priv read NMS-VIEW access SNMP-ACL`<br>`snmp-server user <USER> NMS-RO v3 auth sha <AUTH-KEY> priv aes 128 <PRIV-KEY>`<br>`no snmp-server community <COMMUNITY>` |
| **NCC-SNMP-004** SNMPv3 groups require encryption (priv) | medium | all | An SNMPv3 group at "noauth" or "auth" level still sends data in clear text. Use the "priv" security level. | `snmp-server group <GROUP> v3 priv` |
| **NCC-LOG-001** Logs are sent to a remote syslog host | high | all | Local log buffers are small and lost on reload. A remote syslog server keeps an audit trail an attacker on the device cannot erase. | `logging host <SYSLOG-SERVER-IP>`<br>`logging trap informational` |
| **NCC-LOG-002** Log messages carry date and time stamps | low | all | Without timestamps, log lines from different devices cannot be put in order during an incident review. | `service timestamps log datetime msec localtime show-timezone` |
| **NCC-TIME-001** NTP servers are configured | medium | all | Accurate clocks are needed for log correlation, certificate validation and time-based ACLs. | `ntp server <NTP-SERVER-1>`<br>`ntp server <NTP-SERVER-2>` |
| **NCC-L2-001** Unused switch ports are shut down | medium | switch ([unused] ports) | A live port with nothing on it lets anyone plug in. Ports tagged [unused] or described as unused/spare must be administratively down. | `shutdown` |
| **NCC-L2-002** Access ports are not in VLAN 1 | medium | switch | VLAN 1 is the default VLAN and carries control traffic (CDP, VTP, DTP). User devices belong in a dedicated VLAN. An access port with no "switchport access vlan" line is in VLAN 1. | `switchport access vlan <USER-VLAN>` |
| **NCC-L2-003** BPDU guard is on for access ports | high | switch | BPDU guard err-disables an access port that receives a spanning-tree BPDU, which stops a rogue or looped switch from changing the STP topology. | `spanning-tree portfast`<br>`spanning-tree bpduguard enable` |
| **NCC-L2-004** User ports use port-security or 802.1X | high | switch ([user] ports) | Ports where people plug in (tagged [user]) need some control over which devices may connect: port-security MAC limits or 802.1X authentication. | `switchport port-security`<br>`switchport port-security maximum 2`<br>`switchport port-security violation restrict` |
| **NCC-L2-005** Trunks do not use VLAN 1 as the native VLAN | low | switch | Untagged traffic on a trunk lands in the native VLAN. Leaving it as VLAN 1 enables double-tagging VLAN hopping. Use an unused, dedicated native VLAN. | `switchport trunk native vlan <NATIVE-VLAN>` |
| **NCC-EDGE-001** CDP is disabled on edge interfaces | medium | all ([edge] ports) | CDP advertises the model, IOS version and management address to whatever is on the other side of the link. Turn it off on interfaces facing an ISP, a partner or the internet (tag them [edge]). | `no cdp enable` |
| **NCC-EDGE-002** Edge interfaces filter inbound traffic | high | all ([edge] ports) | An interface facing an untrusted network needs an inbound ACL or membership in a zone-based firewall zone. Otherwise only the routing table stands between the internet and the inside. | `ip access-group EDGE-IN in` |
| **NCC-RTR-001** IP source routing is disabled | medium | router | Source-routed packets let the sender choose the path, which can be used to get around filters. IOS shows "no ip source-route" when it is disabled. | `no ip source-route` |

## Using it in a network change workflow

The tool is built for the pre-check / post-check routine used around change windows.

```mermaid
flowchart LR
    A[Backup running-config<br/>pre-change] --> B[ncc audit pre.cfg<br/>record score]
    B --> C[Apply change]
    C --> D[Backup running-config<br/>post-change]
    D --> E[ncc drift pre.cfg post.cfg<br/>only the planned sections changed?]
    D --> F[ncc audit post.cfg --fail-on high<br/>no new findings?]
    D --> G[ncc golden template post.cfg<br/>still matches the standard?]
    E & F & G --> H{All pass?}
    H -- yes --> I[Close change]
    H -- no --> J[Roll back or fix]
```

1. **Before the change**: save the running-config (`ncc fetch` or your backup tool) and run `ncc audit` so you know the starting score. Any existing findings are not caused by your change.
2. **After the change**: save the config again and run `ncc drift pre.cfg post.cfg`. The output is grouped by section, so you can confirm that only the interfaces or blocks named in the change request moved. Unplanned sections in the diff are the first thing to question.
3. **Re-audit** with `--fail-on high` (or your team's threshold). Exit code 1 means the change introduced or left a high-severity issue.
4. **Golden check** for standard device roles (access switch, branch router): `ncc golden` confirms the device still has every line the standard requires.

### In CI or a scheduled job

| Exit code | Meaning |
|---|---|
| 0 | Passed: nothing at or above `--fail-on`, score at or above `--min-score`, no drift |
| 1 | Policy failure: findings at or above the threshold, score too low, or drift found |
| 2 | Input error: missing file, unterminated banner, invalid rule file, missing template variable |

```yaml
# Example step in a config-backup repository
- run: pip install git+https://github.com/Skull4721/network-config-compliance.git
- run: ncc audit configs/ --fail-on high --min-score 85 --html reports/compliance.html --json reports/compliance.json
```

This repository's own [CI workflow](.github/workflows/ci.yml) runs lint and tests, checks that the remediated sample scores 100% and matches its golden template, and uploads the sample-fleet HTML report as a build artifact.

## Writing and scoping rules

Rules are YAML. The built-in file shows every option; your own files are passed with `--rules` (repeatable).

```yaml
rules:
  - id: ORG-L2-010
    title: Voice ports trust CoS from phones only
    severity: medium
    category: layer2
    description: Why this matters, shown in the report.
    applies_to:
      device_types: [switch]          # router / switch / any "! ncc-device-type:" value
      interface_roles: [user]         # from description tags: "description [user] Desk 2-14"
      exclude_roles: [uplink]
      when_present: "^mls qos$"       # rule is not applicable unless a global line matches
    check:
      type: interface                 # global_present | global_absent | section | interface | exec_timeout
      modes: [access]                 # access | trunk | routed | none
      require: ["^trust device cisco-phone$"]
      # require_any: [...]  forbid: [...]  unless_global: "..."  include_shutdown: true
    remediation:
      - trust device cisco-phone
    references:
      - "Internal standard NET-STD-004"
```

**Interface roles** come from bracketed tags in the description (`[user]`, `[edge, isp]`, `[role:uplink]`) plus roles the tool infers: the port mode (`access`, `trunk`, `routed`, `none`) and `unused` when the description says unused or spare. Tagging ports is the one piece of setup the tool asks for, and most teams already put this information in descriptions.

**Device type** is inferred (any switchport or `spanning-tree mode` means switch, otherwise router) and can be overridden in the file with `! ncc-device-type: firewall`.

**Waivers**: add `! ncc-waive: <RULE-ID> <reason>` anywhere in the config file. Keep the reason specific (ticket number, expiry date), because it is printed in every report.

## Pulling configs over SSH (optional)

```bash
pip install -e ".[fetch]"
export NCC_USERNAME=auditor            # PowerShell: $env:NCC_USERNAME = "auditor"
ncc fetch samples/inventory.example.yaml --out fetched-configs   # prompts for the password if NCC_PASSWORD is unset
ncc audit fetched-configs
```

Credentials are read from `NCC_USERNAME`, `NCC_PASSWORD` and `NCC_ENABLE_SECRET`, or prompted for. They are never written to disk or to the inventory file. Use a read-only account: the command only runs `show running-config`. One unreachable device does not stop the others.

## Architecture

```mermaid
flowchart TB
    subgraph Input
        F[Config files<br/>.cfg .conf .txt .ios]
        N[fetch.py<br/>netmiko, optional]
        R[rules/*.yaml]
        T[Golden template .j2<br/>+ vars .yaml]
    end
    N --> F
    F --> P[parser.py<br/>IOS text to section tree]
    P --> M[model.py<br/>Device, Interface, roles, waivers]
    R --> L[rules.py<br/>load + validate]
    M --> E[engine.py<br/>evaluate checks, score]
    L --> E
    P --> D[drift.py<br/>section-aware diff, golden compare]
    T --> D
    E --> O[report.py<br/>text, JSON, CSV, HTML]
    D --> O
    X[redact.py] -.-> E
    X -.-> D
    C[cli.py<br/>typer, exit codes] --> P & E & D & O & N
```

`parser`, `model`, `rules`, `engine`, `drift` and `redact` are pure functions over strings and dataclasses. File access lives in `cli.py` and `fetch.py`, which is why most tests need no temporary files.

| Path | Purpose |
|---|---|
| `src/netcompliance/parser.py` | IOS config text to a tree of `Block`s; banners, ranges, directives |
| `src/netcompliance/model.py` | Devices, interfaces, role tags, device type inference, waivers |
| `src/netcompliance/rules.py` | Rule schema and validation (bad regexes fail at load time, not mid-audit) |
| `src/netcompliance/engine.py` | Check types, rule evaluation, severity-weighted scoring, fix scripts |
| `src/netcompliance/drift.py` | Section diff, ordered sections (ACLs), Jinja2 golden templates |
| `src/netcompliance/report.py` + `templates/` | JSON, CSV, console and self-contained HTML reports |
| `src/netcompliance/fetch.py` | Optional netmiko collection with an injectable connection factory |
| `src/netcompliance/rules/baseline.yaml` | The built-in rule set |

## Testing

```bash
pip install -r requirements-dev.txt
pip install -e .
ruff check . && ruff format --check .
pytest --cov
```

The suite has 229 tests and measured 99% line and branch coverage on the last local run. They cover:

- every baseline rule with at least one passing and one failing config (a meta-test fails if a new rule lacks either)
- parser edge cases: banners with `^C`, `#`, `%` and ETX delimiters, banner text containing `!` and fake `interface` lines, unterminated banners, `interface range` lists and shorthand, descriptions with quotes, `&`, `<>`, `#`, `%` and `^C`, CRLF and tabs
- drift: reordering, volatile lines, ACL order, numbered ACLs, banners, nested BGP blocks, secret redaction, golden normal and strict modes
- report output: JSON shape, CSV rows, HTML escaping and redaction
- the CLI end to end with Typer's test runner, including every exit code
- `fetch` against a fake netmiko connection, including timeouts, bad output and netmiko not being installed
- the sample data itself, so the demo in this README keeps working

## Tech stack

| Area | Tools |
|---|---|
| Language | Python 3.12+ |
| CLI | Typer |
| Rules | YAML compliance rules |
| Reports | Jinja2 HTML reports |
| Device access | Optional Netmiko fetch over SSH |
| Quality | pytest + coverage, Ruff |
| CI | GitHub Actions |

## Project layout

```text
src/netcompliance/               Config parser, rules engine, drift detection, reports and CLI
samples/configs/                 Example device configs
samples/golden/, samples/fixed/  Golden baselines and fixed versions for drift demos
docs/                            Screenshots
tests/                           pytest suite
```

## What CI checks

Every push and pull request runs [GitHub Actions](.github/workflows/ci.yml):

- **Lint and test**: Lint; Test; Remediated sample config must score 100%; Remediated sample config must match its golden template; Build demo report from sample fleet (findings expected, so exit code is not enforced)

## Design decisions and trade-offs

- **Own parser instead of ciscoconfparse2.** The tool needs a small subset (hierarchy, banners, ranges, directives) and full control over banner handling, which is where generic parsers most often go wrong. Writing it kept the dependency list to three packages and made the edge cases explicit in tests. The cost is that other platforms (NX-OS, ASA, Junos) are not covered.
- **Declarative check types over one Python function per rule.** Most hardening rules are "this line must exist", "this line must not exist", or "every block of this kind must contain X". Five check types cover all 27 rules, so new rules are YAML-only and reviewable by someone who does not write Python. Anything that needs real logic (like the exec-timeout value comparison) becomes a new check type with tests.
- **Score counts each rule once per device.** A switch with 40 ports missing BPDU guard has one failed rule with 40 findings, not 40 failures. This stops large switches from dominating the fleet score, at the cost of not showing scale in the number; the findings count in the report does show it.
- **Severity weights are fixed (10/5/3/1).** Simple to explain in an audit; teams that want different weights can change `SEVERITY_WEIGHT`.
- **Waivers live in the config file.** The exception sits next to the thing it excuses and shows up in diffs and code review. The trade-off is that a waiver disappears if someone replaces the file with a fresh backup; a separate waiver file would be the next step for larger teams.
- **Drift compares sections as sets, except where order matters.** Line-by-line `diff` output on IOS configs is noisy because IOS reorders some lines between versions. Named and numbered ACLs and prefix lists are compared in order because there the order is the behaviour.
- **Redaction by default.** Reports get emailed and attached to tickets. Showing that a secret changed is useful; showing the hash is not.

## Limitations

- Cisco IOS and IOS XE only. NX-OS, ASA, IOS XR and other vendors use different syntax and are not supported.
- Rules see the saved config, not the device's state. Defaults that IOS does not print (for example some `exec-timeout` or `transport input` defaults) are treated as missing, which is the conservative choice but can disagree with what the device actually does.
- BPDU guard via `spanning-tree portfast bpduguard default` is accepted globally without checking that each port is also PortFast.
- Interface roles depend on description tags. Untagged user ports are still checked by the access-port rules, but not by the `[user]`-only port-security rule.
- The golden template check is line-based. It cannot express "any one of these lines" or ranges of values; use a rule for that.
- `fetch` has been tested only against a fake connection in this repository, not against real hardware.
- Only the built-in baseline's CIS item titles were checked; rule references are a pointer to the benchmark, not a claim of full CIS coverage.

## Ideas for later

- A separate waiver file with expiry dates, and a report section for expired waivers
- NX-OS and ASA parsers behind the same rule engine
- Trend tracking: store JSON results per run and chart score over time
- Export findings as SARIF so they show up in GitHub code scanning for a config-backup repository
- Check that ACLs referenced by `access-class` and `ip access-group` actually exist

## License

MIT
