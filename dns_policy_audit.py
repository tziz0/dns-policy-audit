#!/usr/bin/env python3
"""Check a DNS filtering policy before it goes live.

  check   PROFILE             schema errors, rule limit, redundant and obsolete rules
  replay  BEFORE AFTER LOG    which logged hosts would change verdict
  log     LOG                 what a query log export contains

Reads Control D profile exports (JSON) and query log exports (CSV). Everything
runs offline. Standard library only.
"""

from __future__ import annotations

import argparse
import csv
import fnmatch
import json
import re
import sys
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

BLOCK, ALLOW, SPOOF, REDIRECT = range(4)
ACTIONS = {BLOCK: "block", ALLOW: "allow", SPOOF: "spoof", REDIRECT: "redirect"}
RULE_LIMIT = 10_000
# Country and network rules, such as @CA or AS64500. They depend on the resolved
# address, which an offline check does not have.
GEO_RE = re.compile(r"^(!?[@#][a-z]{2}|!?[@#]?as\d+)$")
HOST_RE = re.compile(r"^[a-z0-9_*-]+(\.[a-z0-9_*-]+)*$")


class ProfileError(ValueError):
    """The profile cannot be used at all."""


@dataclass(frozen=True)
class Verdict:
    action: int
    source: str  # the rule or list that decided


@dataclass
class Policy:
    """Custom rules, optional block lists and the default action.

    A custom rule beats a block list. Among custom rules the most specific wins:
    exact host, then closest parent domain, then wildcard, then top-level domain.
    """

    exact: dict[str, int] = field(default_factory=dict)
    globs: list[tuple[str, int]] = field(default_factory=list)
    default: int = ALLOW
    blocklist: frozenset[str] = frozenset()
    geo_rules: int = 0  # counted, not evaluated

    def custom(self, host: str, ignore: str | None = None) -> Verdict | None:
        """The custom rule that decides a host, optionally as if one were gone."""
        def rule(name: str) -> Verdict | None:
            if name != ignore and name in self.exact:
                return Verdict(self.exact[name], name)
            return None

        names = [host, *parents(host)]
        tld = names.pop() if len(names) > 1 else None
        for name in names:
            if found := rule(name):
                return found
        for pattern, action in self.globs:
            if pattern != ignore and fnmatch.fnmatchcase(host, pattern):
                return Verdict(action, pattern)
        return rule(tld) if tld else None

    def verdict(self, host: str) -> Verdict:
        host = normalize(host)
        if found := self.custom(host):
            return found
        for name in (host, *parents(host)):
            if name in self.blocklist:
                return Verdict(BLOCK, f"block list: {name}")
        return Verdict(self.default, "default")


def normalize(host: str) -> str:
    return host.strip().strip(".").lower()


def parents(host: str) -> list[str]:
    """a.b.example.com -> b.example.com, example.com, com"""
    labels = host.split(".")
    return [".".join(labels[i:]) for i in range(1, len(labels))]


def read_hosts(path: Path | None) -> frozenset[str]:
    """One host per line; # starts a comment."""
    if path is None:
        return frozenset()
    lines = (line.split("#")[0].strip() for line in path.read_text("utf-8").splitlines())
    return frozenset(normalize(line) for line in lines if line)


def load_policy(path: Path, blocklist: frozenset[str] = frozenset()) -> tuple[Policy, list[str]]:
    """Read a profile export. Returns the policy and every problem found in it."""
    try:
        data = json.loads(path.read_text("utf-8"))
    except json.JSONDecodeError as exc:
        raise ProfileError(f"{path}: not valid JSON: {exc}") from exc
    profile = data.get("profile", data) if isinstance(data, dict) else None
    if not isinstance(profile, dict) or not isinstance(profile.get("rule"), list):
        raise ProfileError(f"{path}: no profile.rule list; is this a profile export?")

    problems: list[str] = []
    folders = {g["PK"]: g for g in profile.get("grp", []) if isinstance(g, dict) and "PK" in g}
    policy = Policy(default=profile.get("da", {}).get("do", ALLOW), blocklist=blocklist)
    seen: set[str] = set()

    for index, rule in enumerate(profile["rule"]):
        name = rule.get("PK") if isinstance(rule, dict) else None
        if isinstance(name, str) and GEO_RE.match(name.lower()):
            policy.geo_rules += 1
            continue
        if not isinstance(name, str) or not HOST_RE.match(normalize(name)):
            problems.append(f"rule {index}: bad host name {name!r}")
            continue
        host = normalize(name)
        if host in seen:
            problems.append(f"{host}: listed more than once")
            continue
        seen.add(host)

        action = rule.get("action")
        if not isinstance(action, dict) or action.get("do") not in ACTIONS:
            problems.append(f"{host}: missing or unknown action")
            continue
        folder_id = rule.get("group", 0)
        if folder_id and folder_id not in folders:
            problems.append(f"{host}: folder {folder_id} does not exist")
        folder_action = folders.get(folder_id, {}).get("action") or {}
        # Status 0 turns a rule off, or a folder with everything in it. A folder
        # with an action applies it to all of its rules.
        if action.get("status", 1) == 0 or folder_action.get("status", 1) == 0:
            continue
        do = folder_action.get("do", action["do"])
        if "*" in host:
            policy.globs.append((host, do))
        else:
            policy.exact[host] = do

    # Most specific wildcard first: more labels, then more literal characters.
    policy.globs.sort(key=lambda g: (g[0].count("."), len(g[0].replace("*", ""))), reverse=True)
    return policy, problems


def redundant_rules(policy: Policy) -> list[tuple[str, str]]:
    """Exact rules whose closest parent rule already gives the same action."""
    found = []
    for host, action in policy.exact.items():
        parent = next((p for p in parents(host)[:-1] if p in policy.exact), None)
        if parent and policy.exact[parent] == action:
            found.append((host, parent))
    return sorted(found)


def obsolete_allows(policy: Policy) -> list[str]:
    """Allow rules that could go without changing any verdict.

    An allow rule earns its place if, without it, the host or a subdomain would
    get another action: from a custom rule, a block list or the default.
    """
    covered = set()  # every listed domain and all its parents
    for listed in policy.blocklist:
        covered.update((listed, *parents(listed)))
    found = []
    for host, action in policy.exact.items():
        if action != ALLOW:
            continue
        without = policy.custom(host, ignore=host)
        differs = (without.action if without else policy.default) != ALLOW
        # A wildcard can match a subdomain without matching the host itself.
        # Comparing patterns exactly is hard, so any blocking wildcard that names
        # this domain keeps the rule.
        by_glob = any(do == BLOCK and pattern.endswith("." + host) for pattern, do in policy.globs)
        listed = host in covered or any(p in policy.blocklist for p in parents(host))
        if not (differs or by_glob or listed):
            found.append(host)
    return sorted(found)


def read_log(path: Path) -> tuple[Counter[str], Counter[str]]:
    """Queries per host and per action."""
    hosts: Counter[str] = Counter()
    actions: Counter[str] = Counter()
    with path.open(encoding="utf-8", newline="") as handle:
        reader = csv.DictReader(handle)
        if not {"question", "action"} <= set(reader.fieldnames or ()):
            raise ProfileError(f"{path}: expected 'question' and 'action' columns")
        for row in reader:
            hosts[normalize(row["question"])] += 1
            code = row["action"]
            actions[ACTIONS.get(int(code), code) if code.isdigit() else code] += 1
    return hosts, actions


def cmd_check(args: argparse.Namespace) -> int:
    policy, problems = load_policy(args.profile, read_hosts(args.blocklist))
    count = len(policy.exact) + len(policy.globs) + policy.geo_rules
    print(f"{count} active rules ({len(policy.globs)} wildcard), limit {args.limit}")
    if policy.geo_rules:
        print(f"{policy.geo_rules} country or network rules were counted but not checked")
    if count > args.limit:
        problems.append(f"{count} rules is over the limit of {args.limit}")
    for host in sorted(read_hosts(args.protected)):
        verdict = policy.verdict(host)
        if verdict.action == BLOCK:
            problems.append(f"protected host {host} is blocked by {verdict.source}")

    for host, parent in redundant_rules(policy):
        print(f"redundant  {host}: {parent} already does the same")
    if args.blocklist:
        for host in obsolete_allows(policy):
            print(f"obsolete   {host}: allowed, but nothing blocks it")
    for problem in problems:
        print(f"ERROR      {problem}")
    return 1 if problems else 0


def cmd_replay(args: argparse.Namespace) -> int:
    blocklist = read_hosts(args.blocklist)
    before, _ = load_policy(args.before, blocklist)
    after, problems = load_policy(args.after, blocklist)
    hosts, _ = read_log(args.log)
    protected = read_hosts(args.protected)

    changed = 0
    for host, queries in hosts.most_common():
        old, new = before.verdict(host), after.verdict(host)
        if old.action != new.action:
            changed += 1
            print(f"{ACTIONS[old.action]:>8} -> {ACTIONS[new.action]:<8} {host} ({queries} queries, {new.source})")
    print(f"{changed} of {len(hosts)} logged hosts change verdict")
    for host in sorted(protected):
        verdict = after.verdict(host)
        if verdict.action == BLOCK:
            problems.append(f"protected host {host} is blocked by {verdict.source}")
    for problem in problems:
        print(f"ERROR      {problem}")
    return 1 if problems else 0


def cmd_log(args: argparse.Namespace) -> int:
    hosts, actions = read_log(args.log)
    print(f"{sum(hosts.values())} queries, {len(hosts)} hosts")
    for action, queries in actions.most_common():
        print(f"{action:>10} {queries}")
    if not actions.get("block"):
        print("WARNING    no blocked queries in this export, so it cannot show what was blocked by mistake")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(required=True, metavar="COMMAND")

    check = commands.add_parser("check", help="check one profile")
    check.add_argument("profile", type=Path)
    check.add_argument("--limit", type=int, default=RULE_LIMIT, help="rule limit (default %(default)s)")
    check.set_defaults(run=cmd_check)

    replay = commands.add_parser("replay", help="compare two profiles on logged hosts")
    replay.add_argument("before", type=Path)
    replay.add_argument("after", type=Path)
    replay.add_argument("log", type=Path)
    replay.set_defaults(run=cmd_replay)

    for command in (check, replay):
        command.add_argument("--blocklist", type=Path, help="domains blocked by subscribed lists, one per line")
        command.add_argument("--protected", type=Path, help="hosts that must never be blocked, one per line")

    log = commands.add_parser("log", help="summarize a query log")
    log.add_argument("log", type=Path)
    log.set_defaults(run=cmd_log)

    args = parser.parse_args(argv)
    try:
        return args.run(args)
    except (ProfileError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
